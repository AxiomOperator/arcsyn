//! Applies the registry's desired state to a kernel `WireGuard` interface using the
//! standard `ip` (iproute2) and `wg` (wireguard-tools) commands. Linux only.
use std::{
    fmt::Write as _,
    path::Path,
    process::{Command, Stdio},
};

use serde::Deserialize;

#[derive(Deserialize, Debug, Clone)]
pub struct DesiredState {
    pub device: DeviceInfo,
    pub version: String,
    pub refresh_seconds: u64,
    pub expires_in_seconds: u64,
    pub interface: Option<Interface>,
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub firewall: crate::firewall::Firewall,
}
#[derive(Deserialize, Debug, Clone)]
pub struct DeviceInfo {
    pub name: String,
    pub state: String,
}
#[derive(Deserialize, Debug, Clone)]
pub struct Interface {
    /// Overlay address with prefix length, for example 100.96.0.1/16.
    pub address: String,
}
#[derive(Deserialize, Debug, Clone)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
}

pub fn valid_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Values from the registry end up in a config file and on command lines.
/// Refuse anything that could break out of a single field.
fn plain(value: &str) -> Result<&str, String> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        Err(format!(
            "Refusing unexpected value from the registry: {value:?}"
        ))
    } else {
        Ok(value)
    }
}

/// Configuration for `wg syncconf`. Contains the private key: keep it out of logs.
pub fn wg_config(private_key: &str, listen_port: u16, peers: &[Peer]) -> Result<String, String> {
    let mut text = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {listen_port}\n",
        plain(private_key)?
    );
    for peer in peers {
        let allowed = peer
            .allowed_ips
            .iter()
            .map(|ip| plain(ip))
            .collect::<Result<Vec<_>, _>>()?
            .join(", ");
        let _ = write!(
            text,
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n",
            plain(&peer.public_key)?
        );
        if let Some(endpoint) = &peer.endpoint {
            let _ = writeln!(text, "Endpoint = {}", plain(endpoint)?);
        }
    }
    Ok(text)
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            format!("Could not run {program}: {e}. Install iproute2, wireguard-tools and nftables.")
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub fn exists(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Create or update the interface so it matches the desired state exactly.
/// The access rules go in first, so peers never reach an unfiltered interface.
pub fn apply(
    dir: &Path,
    name: &str,
    listen_port: u16,
    private_key: &str,
    address: &str,
    peers: &[Peer],
    inbound: &[crate::firewall::InboundRule],
) -> Result<(), String> {
    let config = wg_config(private_key, listen_port, peers)?;
    let address = plain(address)?;
    crate::firewall::apply(dir, name, inbound)?;
    if !exists(name) {
        run("ip", &["link", "add", "dev", name, "type", "wireguard"])?;
    }
    let path = dir.join(format!("{name}.conf"));
    crate::write_private(&path, &config)?;
    let path_text = path.to_string_lossy().into_owned();
    // syncconf adds, changes and removes peers in one step without dropping unchanged ones.
    let synced = run("wg", &["syncconf", name, &path_text]);
    let _ = std::fs::remove_file(&path);
    synced?;
    run("ip", &["address", "flush", "dev", name])?;
    run("ip", &["address", "add", address, "dev", name])?;
    run("ip", &["link", "set", "up", "dev", name])
}

/// Delete the interface, then its access rules. Returns whether there was either.
pub fn remove(name: &str) -> Result<bool, String> {
    let link = if exists(name) {
        run("ip", &["link", "del", "dev", name])?;
        true
    } else {
        false
    };
    Ok(crate::firewall::remove(name)? || link)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(endpoint: Option<&str>) -> Peer {
        Peer {
            name: "b".into(),
            public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            allowed_ips: vec!["100.96.0.2/32".into()],
            endpoint: endpoint.map(Into::into),
        }
    }
    #[test]
    fn config_lists_peers() {
        let text = wg_config(
            "cHJpdmF0ZQ==",
            51820,
            &[peer(Some("172.18.0.4:51820")), peer(None)],
        )
        .unwrap();
        assert!(text.starts_with("[Interface]\nPrivateKey = cHJpdmF0ZQ==\nListenPort = 51820\n"));
        assert_eq!(text.matches("[Peer]").count(), 2);
        assert_eq!(text.matches("Endpoint = 172.18.0.4:51820").count(), 1);
        assert!(text.contains("AllowedIPs = 100.96.0.2/32"));
    }
    #[test]
    fn config_rejects_injected_lines() {
        let mut bad = peer(None);
        bad.allowed_ips = vec!["100.96.0.2/32\nPostUp = sh".into()];
        assert!(wg_config("key", 1, &[bad]).is_err());
        assert!(wg_config("key", 1, &[peer(Some("host:1 # x"))]).is_err());
    }
    #[test]
    fn interface_names() {
        assert!(valid_interface_name("arcsyn0"));
        for s in ["", "a b", "sixteen-chars-xx", "../x"] {
            assert!(!valid_interface_name(s), "{s}");
        }
    }
}
