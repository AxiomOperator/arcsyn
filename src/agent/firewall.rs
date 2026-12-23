//! Enforces access rules on the receiving device with nftables. Linux only.
//!
//! Traffic arriving on the overlay interface is dropped unless it is a reply to a
//! connection this device opened or an access rule allows it. Other interfaces are
//! untouched. The ruleset replaces itself atomically on every change.
use std::{
    fmt::Write as _,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
};

use serde::Deserialize;

/// What the registry says this device must accept on its overlay interface.
/// Missing from an older registry's reply means nothing is accepted.
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
pub struct Firewall {
    #[serde(default)]
    pub inbound: Vec<InboundRule>,
}
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct InboundRule {
    /// Overlay addresses of the devices allowed to connect.
    pub sources: Vec<String>,
    /// tcp, udp, icmp or all.
    pub protocol: String,
    /// Ports or ranges such as "22" or "8000-8100". Empty means every port.
    #[serde(default)]
    pub ports: Vec<String>,
}

/// One table per interface, so several agents on one host would not collide.
pub fn table(interface: &str) -> String {
    format!("arcsyn_{}", interface.replace('-', "_"))
}

fn port(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("Refusing unexpected port from the registry: {text:?}"))
}

/// The complete nftables script. Every value from the registry is parsed, never pasted.
pub fn ruleset(interface: &str, rules: &[InboundRule]) -> Result<String, String> {
    if !crate::tunnel::valid_interface_name(interface) {
        return Err(format!("Invalid interface name {interface:?}"));
    }
    let mut lines = String::new();
    for rule in rules {
        let sources = rule
            .sources
            .iter()
            .map(|s| {
                s.parse::<Ipv4Addr>()
                    .map(|a| a.to_string())
                    .map_err(|_| format!("Refusing unexpected source from the registry: {s:?}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if sources.is_empty() {
            continue;
        }
        let from = format!("ip saddr {{ {} }}", sources.join(", "));
        let mut ports = Vec::new();
        for p in &rule.ports {
            ports.push(match p.split_once('-') {
                Some((a, b)) => {
                    let (a, b) = (port(a)?, port(b)?);
                    if a > b {
                        return Err(format!("Refusing unexpected port range {p:?}"));
                    }
                    format!("{a}-{b}")
                }
                None => port(p)?.to_string(),
            });
        }
        let line = match (rule.protocol.as_str(), ports.is_empty()) {
            ("tcp" | "udp", true) => format!("{from} meta l4proto {} accept", rule.protocol),
            ("tcp" | "udp", false) => {
                format!(
                    "{from} {} dport {{ {} }} accept",
                    rule.protocol,
                    ports.join(", ")
                )
            }
            ("icmp", true) => format!("{from} meta l4proto icmp accept"),
            ("all", true) => format!("{from} accept"),
            _ => {
                return Err(format!(
                    "Refusing unexpected rule from the registry: {} {:?}",
                    rule.protocol, rule.ports
                ));
            }
        };
        let _ = writeln!(lines, "\t\t{line}");
    }
    let t = table(interface);
    // Creating then deleting the table first makes the replacement atomic and idempotent.
    Ok(format!(
        "table inet {t} {{}}\ndelete table inet {t}\ntable inet {t} {{\n\tchain inbound {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tiifname != \"{interface}\" accept\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n{lines}\t\tdrop\n\t}}\n}}\n"
    ))
}

fn nft(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("nft")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Could not run nft: {e}. Install nftables."))
}

/// Install the rules for the interface, replacing any earlier set.
pub fn apply(dir: &Path, interface: &str, rules: &[InboundRule]) -> Result<(), String> {
    let script = ruleset(interface, rules)?;
    let path = dir.join(format!("{}.nft", table(interface)));
    crate::write_private(&path, &script)?;
    let path_text = path.to_string_lossy().into_owned();
    let output = nft(&["-f", &path_text]);
    let _ = std::fs::remove_file(&path);
    let output = output?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft could not load the access rules: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Delete the interface's table. Returns whether there was one.
pub fn remove(interface: &str) -> Result<bool, String> {
    let t = table(interface);
    // Without nft there can be no table to remove.
    let Ok(listed) = nft(&["list", "table", "inet", &t]) else {
        return Ok(false);
    };
    if !listed.status.success() {
        return Ok(false);
    }
    let deleted = nft(&["delete", "table", "inet", &t])?;
    if deleted.status.success() {
        Ok(true)
    } else {
        Err(format!(
            "nft could not remove the access rules: {}",
            String::from_utf8_lossy(&deleted.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule(protocol: &str, ports: &[&str]) -> InboundRule {
        InboundRule {
            sources: vec!["100.96.0.1".into(), "100.96.0.3".into()],
            protocol: protocol.into(),
            ports: ports.iter().map(|p| (*p).into()).collect(),
        }
    }
    #[test]
    fn renders_each_protocol() {
        let script = ruleset(
            "arcsyn0",
            &[
                rule("tcp", &["22", "8000-8100"]),
                rule("udp", &[]),
                rule("icmp", &[]),
                rule("all", &[]),
            ],
        )
        .unwrap();
        assert!(
            script.starts_with("table inet arcsyn_arcsyn0 {}\ndelete table inet arcsyn_arcsyn0\n")
        );
        assert!(script.contains("iifname != \"arcsyn0\" accept"));
        assert!(
            script
                .contains("ip saddr { 100.96.0.1, 100.96.0.3 } tcp dport { 22, 8000-8100 } accept")
        );
        assert!(script.contains("ip saddr { 100.96.0.1, 100.96.0.3 } meta l4proto udp accept"));
        assert!(script.contains("meta l4proto icmp accept"));
        assert!(script.contains("ip saddr { 100.96.0.1, 100.96.0.3 } accept"));
        assert!(script.trim_end().ends_with("drop\n\t}\n}"));
    }
    #[test]
    fn no_rules_drops_everything_on_the_overlay() {
        let script = ruleset("arcsyn0", &[]).unwrap();
        assert!(!script.contains("saddr"));
        assert!(script.contains("\t\tdrop\n"));
    }
    #[test]
    fn rejects_unexpected_values() {
        let mut bad = rule("tcp", &["22"]);
        bad.sources = vec!["100.96.0.1 } accept #".into()];
        assert!(ruleset("arcsyn0", &[bad]).is_err());
        for (protocol, ports) in [
            ("tcp", &["0"][..]),
            ("tcp", &["90-80"]),
            ("icmp", &["22"]),
            ("sctp", &[]),
        ] {
            assert!(
                ruleset("arcsyn0", &[rule(protocol, ports)]).is_err(),
                "{protocol} {ports:?}"
            );
        }
        assert!(ruleset("bad name", &[]).is_err());
    }
    #[test]
    fn table_names_are_nft_identifiers() {
        assert_eq!(table("mesh-0"), "arcsyn_mesh_0");
    }
}
