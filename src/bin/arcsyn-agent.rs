//! ArcSyn agent: enrolls this device and keeps its tunnel in the desired state.
//!
//! The `WireGuard` key pair is generated here and the private key never leaves this
//! machine. Only the public key is sent. `up` applies the registry's configuration
//! to a kernel interface on Linux and removes it when access ends or expires.
#[path = "../agent/firewall.rs"]
mod firewall;
#[path = "../agent/tunnel.rs"]
mod tunnel;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

/// Versioned independently of the registry; see comparison.md.
const AGENT_VERSION: &str = "0.4.0";

#[derive(Parser)]
#[command(
    name = "arcsyn-agent",
    version = AGENT_VERSION,
    about = "Enroll this device with an ArcSyn registry and run its tunnel"
)]
struct Cli {
    /// Directory for this device's private key and enrollment record.
    #[arg(long, env = "ARCSYN_AGENT_DIR", global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll with a single-use key that an administrator issued for this device.
    Enroll {
        /// Registry address, for example <http://127.0.0.1:8080>
        #[arg(long, env = "ARCSYN_SERVER")]
        server: String,
        /// Enrollment key from the admin UI.
        #[arg(long, env = "ARCSYN_ENROLLMENT_KEY", hide_env_values = true)]
        key: String,
        /// Replace an existing enrollment with a new key pair.
        #[arg(long)]
        force: bool,
    },
    /// Sign in with a username and password, then enroll this device.
    Login {
        /// Registry address, for example <http://127.0.0.1:8080>
        #[arg(long, env = "ARCSYN_SERVER")]
        server: String,
        #[arg(long, short)]
        username: String,
        /// Device name. Defaults to this computer's hostname.
        #[arg(long)]
        name: Option<String>,
        /// Replace an existing enrollment with a new key pair.
        #[arg(long)]
        force: bool,
    },
    /// Show this device's enrollment record.
    Status,
    /// Fetch this device's configuration and keep the tunnel interface in step with it.
    /// Linux only; needs `CAP_NET_ADMIN`, iproute2, wireguard-tools and nftables.
    Up {
        /// Interface name.
        #[arg(long, default_value = "arcsyn0")]
        interface: String,
        /// UDP port the interface listens on.
        #[arg(long, default_value_t = 51820)]
        listen_port: u16,
        /// host:port where peers can reach this device. Omit if peers cannot reach it
        /// directly; it then connects out to peers that publish an endpoint.
        #[arg(long, env = "ARCSYN_ENDPOINT")]
        endpoint: Option<String>,
        /// Sync and apply once, then exit and leave the interface in place.
        #[arg(long)]
        once: bool,
    },
    /// Remove the tunnel interface.
    Down {
        #[arg(long, default_value = "arcsyn0")]
        interface: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Record {
    server: String,
    device_id: String,
    name: String,
    state: String,
    public_key: String,
}

fn default_state_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.unwrap_or_else(|| PathBuf::from(".")).join("arcsyn")
}

/// A WireGuard-compatible (clamped Curve25519) key pair, base64-encoded.
fn generate_keypair() -> (String, String) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// Write a file readable only by the current user.
fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("Could not write {}: {e}", path.display());
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(fail)?;
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").map_err(|_| "USERNAME is not set".to_string())?;
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("Could not run icacls: {e}"))?;
        if !status.success() {
            return Err(format!("Could not restrict access to {}", path.display()));
        }
    }
    file.write_all(contents.as_bytes()).map_err(fail)
}

fn normalize_server(server: &str) -> String {
    let server = server.trim().trim_end_matches('/').to_owned();
    if let Some(rest) = server.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or_default();
        let loopback = ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .any(|h| authority == *h || authority.starts_with(&format!("{h}:")));
        if !loopback {
            eprintln!(
                "warning: {server} does not use TLS. Credentials and keys cross the network unencrypted."
            );
        }
    }
    server
}

fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
}

async fn send(request: reqwest::RequestBuilder, server: &str) -> Result<Value, String> {
    let response = request
        .send()
        .await
        .map_err(|e| format!("Could not reach {server}: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        return Err(format!(
            "The registry refused the request ({status}): {text}"
        ));
    }
    if status == reqwest::StatusCode::NO_CONTENT {
        return Ok(Value::Null);
    }
    response
        .json()
        .await
        .map_err(|e| format!("Unexpected reply from {server}: {e}"))
}

/// Generate a key pair, register the public key and save the enrollment locally.
async fn enroll(
    dir: &Path,
    server: &str,
    force: bool,
    session: Option<&str>,
    mut body: Value,
) -> Result<(), String> {
    let record_path = dir.join("device.json");
    if record_path.exists() && !force {
        return Err(format!(
            "This device is already enrolled (see {}). Pass --force to enroll again with a new key pair.",
            record_path.display()
        ));
    }
    fs::create_dir_all(dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    let (private_key, public_key) = generate_keypair();
    // Keep the new private key beside the old one until the registry accepts the public key.
    let pending = dir.join("private.key.new");
    write_private(&pending, &format!("{private_key}\n"))?;
    body["public_key"] = json!(public_key);
    let mut request = reqwest::Client::new()
        .post(format!("{server}/api/enroll"))
        .json(&body);
    if let Some(token) = session {
        request = request.bearer_auth(token);
    }
    let device = match send(request, server).await {
        Ok(device) => device,
        Err(e) => {
            let _ = fs::remove_file(&pending);
            return Err(e);
        }
    };
    fs::rename(&pending, dir.join("private.key"))
        .map_err(|e| format!("Could not save the private key: {e}"))?;
    let token = device["device_token"]
        .as_str()
        .ok_or("The registry did not issue a device credential.")?;
    write_private(&dir.join("device.token"), &format!("{token}\n"))?;
    let record = Record {
        server: server.to_owned(),
        device_id: device["id"].as_str().unwrap_or_default().to_owned(),
        name: device["name"].as_str().unwrap_or_default().to_owned(),
        state: device["state"].as_str().unwrap_or_default().to_owned(),
        public_key,
    };
    let text = serde_json::to_string_pretty(&record).expect("serialize record");
    fs::write(&record_path, text + "\n")
        .map_err(|e| format!("Could not write {}: {e}", record_path.display()))?;
    println!(
        "Enrolled {} ({}). An administrator must approve it before it receives access.",
        record.name, record.state
    );
    println!("Public key: {}", record.public_key);
    println!("Private key saved to {}", dir.join("private.key").display());
    Ok(())
}

async fn run(cli: Cli) -> Result<(), String> {
    let dir = cli.state_dir.unwrap_or_else(default_state_dir);
    match cli.command {
        Command::Enroll { server, key, force } => {
            let server = normalize_server(&server);
            enroll(
                &dir,
                &server,
                force,
                None,
                json!({"enrollment_key": key.trim()}),
            )
            .await
        }
        Command::Login {
            server,
            username,
            name,
            force,
        } => {
            let server = normalize_server(&server);
            let name = name
                .or_else(hostname)
                .ok_or("Could not determine this computer's hostname. Pass --name.")?;
            let password = match std::env::var("ARCSYN_PASSWORD") {
                Ok(p) => p,
                Err(_) => rpassword::prompt_password(format!("Password for {username}: "))
                    .map_err(|e| format!("Could not read the password: {e}"))?,
            };
            let client = reqwest::Client::new();
            let login = client
                .post(format!("{server}/api/login"))
                .json(&json!({"username": username, "password": password}));
            let session = send(login, &server).await?;
            let token = session["token"]
                .as_str()
                .ok_or("The registry did not return a session.")?
                .to_owned();
            let result = enroll(&dir, &server, force, Some(&token), json!({"name": name})).await;
            // The session is only needed for enrollment.
            let logout = client
                .post(format!("{server}/api/logout"))
                .bearer_auth(&token);
            let _ = send(logout, &server).await;
            result
        }
        Command::Status => {
            let path = dir.join("device.json");
            let text = fs::read_to_string(&path)
                .map_err(|_| format!("Not enrolled. No record at {}.", path.display()))?;
            let record: Record = serde_json::from_str(&text)
                .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
            println!("Device:     {}", record.name);
            println!("Device ID:  {}", record.device_id);
            println!("Registry:   {}", record.server);
            println!("Public key: {}", record.public_key);
            println!("State at enrollment: {}", record.state);
            let credential = dir.join("device.token").exists();
            println!(
                "Device credential: {}",
                if credential {
                    "present"
                } else {
                    "missing (enroll again with --force)"
                }
            );
            Ok(())
        }
        Command::Up {
            interface,
            listen_port,
            endpoint,
            once,
        } => up(&dir, &interface, listen_port, endpoint, once).await,
        Command::Down { interface } => {
            check_interface(&interface)?;
            if tunnel::remove(&interface)? {
                println!("Removed {interface}.");
            } else {
                println!("{interface} is not present.");
            }
            Ok(())
        }
    }
}

fn check_interface(name: &str) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("Tunnels are supported on Linux only in this version.".into());
    }
    if tunnel::valid_interface_name(name) {
        Ok(())
    } else {
        Err("Use an interface name of up to 15 letters, digits, hyphens or underscores.".into())
    }
}

enum SyncError {
    /// The registry no longer accepts this device's credential.
    Rejected(String),
    Unavailable(String),
}

async fn fetch(
    client: &reqwest::Client,
    server: &str,
    token: &str,
    endpoint: Option<&str>,
) -> Result<tunnel::DesiredState, SyncError> {
    let response = client
        .post(format!("{server}/api/agent/sync"))
        .bearer_auth(token)
        // Declaring the firewall capability: a registry gives peers only to agents that enforce rules.
        .json(&json!({ "endpoint": endpoint, "capabilities": ["firewall"] }))
        .send()
        .await
        .map_err(|e| SyncError::Unavailable(format!("Could not reach {server}: {e}")))?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        let text = response.text().await.unwrap_or_default();
        return Err(SyncError::Rejected(text));
    }
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        return Err(SyncError::Unavailable(format!(
            "The registry answered {status}: {text}"
        )));
    }
    response
        .json()
        .await
        .map_err(|e| SyncError::Unavailable(format!("Unexpected reply from {server}: {e}")))
}

/// Replace peer host names with addresses so one unresolvable peer cannot block the rest.
async fn resolve(peers: &[tunnel::Peer]) -> Vec<tunnel::Peer> {
    let mut resolved = Vec::with_capacity(peers.len());
    for peer in peers {
        let mut peer = peer.clone();
        if let Some(endpoint) = peer.endpoint.take() {
            let address = tokio::net::lookup_host(endpoint.as_str())
                .await
                .ok()
                .and_then(|mut a| a.next());
            if let Some(address) = address {
                peer.endpoint = Some(address.to_string());
            } else {
                eprintln!(
                    "warning: could not resolve {endpoint} for peer {}; waiting for it to connect",
                    peer.name
                );
            }
        }
        resolved.push(peer);
    }
    resolved
}

async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {},
        () = terminate => {},
    }
}

/// Everything `up` needs between syncs.
struct Tunnel<'a> {
    dir: &'a Path,
    interface: &'a str,
    listen_port: u16,
    private_key: String,
    /// Version of the configuration on the interface, if any.
    applied: Option<String>,
    /// When the last configuration stops being valid without a renewal.
    deadline: Option<Instant>,
    announced: String,
}
impl Tunnel<'_> {
    /// Make the interface match a fresh desired state.
    async fn converge(&mut self, state: &tunnel::DesiredState) -> Result<(), String> {
        self.deadline = Some(Instant::now() + Duration::from_secs(state.expires_in_seconds));
        if state.device.state == "revoked" {
            tunnel::remove(self.interface)?;
            return Err(format!(
                "{} was revoked. Its interface was removed. Enroll a new key pair to rejoin.",
                state.device.name
            ));
        }
        let Some(config) = &state.interface else {
            let removed = tunnel::remove(self.interface)?;
            self.applied = None;
            let message = format!(
                "{} is {}: no network access.",
                state.device.name, state.device.state
            );
            if removed || message != self.announced {
                let suffix = if removed { " Interface removed." } else { "" };
                println!("{message}{suffix}");
                self.announced = message;
            }
            return Ok(());
        };
        if self.applied.as_deref() == Some(&state.version) && tunnel::exists(self.interface) {
            return Ok(());
        }
        let peers = resolve(&state.peers).await;
        if let Err(error) = tunnel::apply(
            self.dir,
            self.interface,
            self.listen_port,
            &self.private_key,
            &config.address,
            &peers,
            &state.firewall.inbound,
        ) {
            // Fail closed: never leave a half-applied interface behind.
            let _ = tunnel::remove(self.interface);
            self.applied = None;
            return Err(error);
        }
        let names: Vec<&str> = state.peers.iter().map(|p| p.name.as_str()).collect();
        let listed = if names.is_empty() {
            String::new()
        } else {
            format!(": {}", names.join(", "))
        };
        println!(
            "Applied configuration {} to {}: {} with {} peer(s){listed}; {} inbound rule(s)",
            state.version,
            self.interface,
            config.address,
            names.len(),
            state.firewall.inbound.len()
        );
        self.applied = Some(state.version.clone());
        self.announced.clear();
        Ok(())
    }
    /// The registry could not be reached. Keep the last configuration until it expires.
    fn unavailable(&mut self, reason: &str) -> Result<(), String> {
        eprintln!("warning: {reason}");
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            if tunnel::remove(self.interface)? {
                eprintln!(
                    "The configuration expired before the registry could renew it. Interface removed."
                );
            }
            self.applied = None;
            self.deadline = None;
        }
        Ok(())
    }
}

/// The sync loop. Fails closed: the interface exists only while the registry says the
/// device is approved, and is removed when the last configuration expires unrenewed.
async fn up(
    dir: &Path,
    interface: &str,
    listen_port: u16,
    endpoint: Option<String>,
    once: bool,
) -> Result<(), String> {
    check_interface(interface)?;
    let read = |file: &str, missing: &str| {
        fs::read_to_string(dir.join(file))
            .map(|t| t.trim().to_owned())
            .map_err(|_| missing.to_owned())
    };
    let record: Record = serde_json::from_str(&read(
        "device.json",
        "Not enrolled. Run arcsyn-agent enroll or login first.",
    )?)
    .map_err(|e| format!("Could not read the enrollment record: {e}"))?;
    let token = read(
        "device.token",
        "This enrollment has no device credential. Enroll again with --force.",
    )?;
    let endpoint = endpoint
        .map(|e| e.trim().to_owned())
        .filter(|e| !e.is_empty());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Could not create the HTTP client: {e}"))?;
    let mut tunnel = Tunnel {
        dir,
        interface,
        listen_port,
        private_key: read(
            "private.key",
            "The private key is missing. Enroll again with --force.",
        )?,
        applied: None,
        deadline: None,
        announced: String::new(),
    };

    // Never resume from an interface left by an earlier run: only fresh state grants access.
    if tunnel::remove(interface)? {
        println!("Removed {interface} left from an earlier run.");
    }
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut refresh = Duration::from_secs(30);
    loop {
        match fetch(&client, &record.server, &token, endpoint.as_deref()).await {
            Ok(state) => {
                refresh = Duration::from_secs(state.refresh_seconds.clamp(2, 3600));
                tunnel.converge(&state).await?;
            }
            Err(SyncError::Rejected(reason)) => {
                tunnel::remove(interface)?;
                return Err(format!(
                    "The registry rejected this device's credential: {reason}"
                ));
            }
            Err(SyncError::Unavailable(reason)) => tunnel.unavailable(&reason)?,
        }
        if once {
            return Ok(());
        }
        tokio::select! {
            () = tokio::time::sleep(refresh) => {}
            () = &mut shutdown => {
                tunnel::remove(interface)?;
                println!("Stopped. {interface} removed.");
                return Ok(());
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keypair_is_wireguard_compatible() {
        let (private_key, public_key) = generate_keypair();
        let secret = STANDARD.decode(&private_key).unwrap();
        assert_eq!(secret.len(), 32);
        assert_eq!(secret[0] & 7, 0);
        assert_eq!(secret[31] & 128, 0);
        assert_eq!(secret[31] & 64, 64);
        let derived = PublicKey::from(&StaticSecret::from(<[u8; 32]>::try_from(secret).unwrap()));
        assert_eq!(STANDARD.encode(derived.as_bytes()), public_key);
    }
}
