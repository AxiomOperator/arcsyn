//! Mesh Control agent: enrolls this device with a registry.
//!
//! The `WireGuard` key pair is generated here and the private key never leaves this
//! machine. Only the public key is sent. The agent does not configure tunnels yet.
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Parser)]
#[command(
    name = "mesh-agent",
    version,
    about = "Enroll this device with a Mesh Control registry"
)]
struct Cli {
    /// Directory for this device's private key and enrollment record.
    #[arg(long, env = "MESH_AGENT_DIR", global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll with a single-use key that an administrator issued for this device.
    Enroll {
        /// Registry address, for example <http://127.0.0.1:8080>
        #[arg(long, env = "MESH_SERVER")]
        server: String,
        /// Enrollment key from the admin UI.
        #[arg(long, env = "MESH_ENROLLMENT_KEY", hide_env_values = true)]
        key: String,
        /// Replace an existing enrollment with a new key pair.
        #[arg(long)]
        force: bool,
    },
    /// Sign in with a username and password, then enroll this device.
    Login {
        /// Registry address, for example <http://127.0.0.1:8080>
        #[arg(long, env = "MESH_SERVER")]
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
    base.unwrap_or_else(|| PathBuf::from("."))
        .join("mesh-control")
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
            let password = match std::env::var("MESH_PASSWORD") {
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
            Ok(())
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
