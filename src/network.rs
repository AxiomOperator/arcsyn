//! Overlay addressing and the desired state that agents fetch with their device
//! credential.
//!
//! Approval alone gives a device an address but no peers. Access rules (see
//! `access`) decide which approved devices peer and what each one accepts.
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::digest;
use crate::devices::Device;
use crate::{Result, storage};

/// Agents declare this capability when they enforce inbound rules. Agents that do not
/// get an address but no peers, so an older agent can never be over-permissive.
const FIREWALL_CAPABILITY: &str = "firewall";

/// Prefix for device credentials, so they are never mistaken for user sessions.
pub const DEVICE_TOKEN_PREFIX: &str = "asd_";

/// Overlay network settings, read once at startup.
#[derive(Clone, Debug)]
pub struct Network {
    /// Normalized IPv4 prefix, for example 100.96.0.0/16.
    pub prefix: String,
    pub prefix_len: i32,
    /// How often agents should fetch their desired state.
    pub refresh_seconds: u64,
    /// How long an agent may keep a configuration without reaching the controller.
    pub ttl_seconds: u64,
}
impl Network {
    pub async fn from_env(pool: &PgPool) -> Network {
        let raw = std::env::var("ARCSYN_OVERLAY_PREFIX").unwrap_or_else(|_| "100.96.0.0/16".into());
        let (prefix, prefix_len, family): (String, i32, i32) =
            sqlx::query_as("SELECT ($1::cidr)::text, masklen($1::cidr), family($1::cidr)")
                .bind(&raw)
                .fetch_one(pool)
                .await
                .unwrap_or_else(|_| {
                    panic!("ARCSYN_OVERLAY_PREFIX {raw:?} must be a network prefix such as 100.96.0.0/16, with no host bits set")
                });
        assert!(
            family == 4 && (8..=30).contains(&prefix_len),
            "ARCSYN_OVERLAY_PREFIX must be an IPv4 prefix from /8 to /30"
        );
        let seconds = |name: &str, default: u64| {
            std::env::var(name).map_or(default, |v| {
                v.parse()
                    .unwrap_or_else(|_| panic!("{name} must be a whole number of seconds"))
            })
        };
        let refresh_seconds = seconds("ARCSYN_REFRESH_SECONDS", 30);
        let ttl_seconds = seconds("ARCSYN_CONFIG_TTL_SECONDS", 300);
        assert!(
            (2..=3600).contains(&refresh_seconds),
            "ARCSYN_REFRESH_SECONDS must be between 2 and 3600"
        );
        assert!(
            ttl_seconds >= refresh_seconds * 3,
            "ARCSYN_CONFIG_TTL_SECONDS must be at least three refresh intervals"
        );
        println!(
            "Overlay {prefix}; agents refresh every {refresh_seconds}s; configurations expire after {ttl_seconds}s"
        );
        Network {
            prefix,
            prefix_len,
            refresh_seconds,
            ttl_seconds,
        }
    }
}

/// Give the device the lowest free host address in the overlay prefix.
/// Addresses are never reused, including after revocation.
pub async fn allocate(
    tx: &mut Transaction<'_, Postgres>,
    device: Uuid,
    net: &Network,
) -> Result<()> {
    // Serialize allocation so two approvals cannot pick the same address.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('arcsyn.address-allocation'))")
        .execute(&mut **tx)
        .await
        .map_err(storage)?;
    let address: Option<String> = sqlx::query_scalar(
        "SELECT host($1::inet + n)
        FROM generate_series(1::bigint, (1::bigint << (32 - masklen($1::cidr))) - 2) AS n
        WHERE host($1::inet + n) NOT IN (SELECT address FROM devices WHERE address IS NOT NULL)
        ORDER BY n LIMIT 1",
    )
    .bind(&net.prefix)
    .fetch_optional(&mut **tx)
    .await
    .map_err(storage)?;
    let address = address.ok_or((
        StatusCode::CONFLICT,
        "The overlay network has no free addresses.",
    ))?;
    sqlx::query("UPDATE devices SET address=$2 WHERE id=$1")
        .bind(device)
        .bind(address)
        .execute(&mut **tx)
        .await
        .map_err(storage)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    /// Where peers can reach this device, as host:port. Omit if peers must wait for it to connect.
    #[serde(default)]
    endpoint: Option<String>,
    /// What the agent can enforce, for example `["firewall"]`.
    #[serde(default)]
    capabilities: Vec<String>,
}
#[derive(Serialize)]
struct Interface {
    /// Address with the overlay prefix length, for example 100.96.0.1/16.
    address: String,
}
#[derive(Serialize)]
struct Peer {
    name: String,
    public_key: String,
    allowed_ips: Vec<String>,
    endpoint: Option<String>,
}
/// Traffic this device must accept on its overlay interface. Everything else
/// arriving there, except replies, is dropped by its agent.
#[derive(Serialize)]
struct InboundRule {
    sources: Vec<String>,
    protocol: String,
    ports: Vec<String>,
}
#[derive(Serialize)]
struct Firewall {
    inbound: Vec<InboundRule>,
}
#[derive(Serialize)]
struct DesiredState {
    interface: Option<Interface>,
    peers: Vec<Peer>,
    firewall: Firewall,
}

/// host:port, where host is a DNS name, an IPv4 address or a bracketed IPv6 address.
pub fn valid_endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let port_ok = port.parse::<u16>().is_ok_and(|p| p > 0);
    let host_ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        (1..=253).contains(&host.len())
            && !host.starts_with(['-', '.'])
            && !host.ends_with(['-', '.'])
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    };
    port_ok && host_ok
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
/// Called by the agent with its device credential. Records that the device was seen
/// and returns its desired state. Only approved devices get an interface. Their peers
/// are the approved devices an access rule connects them to, in either direction, and
/// their inbound rules list who may open connections to them.
pub async fn sync(
    State(pool): State<PgPool>,
    State(net): State<Network>,
    headers: HeaderMap,
    Json(input): Json<SyncRequest>,
) -> Result<Json<Value>> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|t| t.starts_with(DEVICE_TOKEN_PREFIX))
        .ok_or((StatusCode::UNAUTHORIZED, "Send this device's credential."))?;
    let endpoint = input
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    if endpoint.is_some_and(|e| !valid_endpoint(e)) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Use host:port for the endpoint, for example 203.0.113.10:51820.",
        ));
    }
    let device = sqlx::query_as::<_, Device>(
        "UPDATE devices SET last_seen=now(), endpoint=$2 WHERE token_hash=$1 RETURNING *",
    )
    .bind(digest(token))
    .bind(endpoint)
    .fetch_optional(&pool)
    .await
    .map_err(storage)?
    .ok_or((
        StatusCode::UNAUTHORIZED,
        "Unknown device credential. Enroll this device again.",
    ))?;
    let enforces = input.capabilities.iter().any(|c| c == FIREWALL_CAPABILITY);
    let desired = match (&device.state[..], &device.address) {
        ("approved", Some(address)) => {
            let (peers, inbound) = if enforces {
                (
                    peers(&pool, device.id).await?,
                    inbound(&pool, device.id).await?,
                )
            } else {
                (Vec::new(), Vec::new())
            };
            DesiredState {
                interface: Some(Interface {
                    address: format!("{address}/{}", net.prefix_len),
                }),
                peers,
                firewall: Firewall { inbound },
            }
        }
        _ => DesiredState {
            interface: None,
            peers: Vec::new(),
            firewall: Firewall {
                inbound: Vec::new(),
            },
        },
    };
    let bytes = serde_json::to_vec(&desired).expect("serialize desired state");
    let version = hex(&digest_bytes(&bytes)[..8]);
    let mut body = json!(desired);
    body["device"] = json!({"id": device.id, "name": device.name, "state": device.state});
    body["version"] = json!(version);
    body["refresh_seconds"] = json!(net.refresh_seconds);
    body["expires_in_seconds"] = json!(net.ttl_seconds);
    if !enforces {
        body["notice"] = json!(
            "This agent does not enforce access rules, so it gets no peers. Upgrade arcsyn-agent."
        );
    }
    Ok(Json(body))
}

/// Groups the device belongs to, as a SQL fragment for `$1`.
const MY_GROUPS: &str = "SELECT group_id FROM group_members WHERE device_id=$1";
/// Devices that can be peers: approved, addressed and keyed.
const USABLE: &str = "d.state='approved' AND d.address IS NOT NULL AND d.public_key IS NOT NULL";

/// Approved devices connected to this one by a rule in either direction.
async fn peers(pool: &PgPool, id: Uuid) -> Result<Vec<Peer>> {
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT d.name, d.public_key, d.address, d.endpoint FROM devices d
        WHERE d.id <> $1 AND {USABLE} AND d.id IN (
            SELECT m.device_id FROM access_rules r JOIN group_members m ON m.group_id=r.source_group
            WHERE r.destination_group IN ({MY_GROUPS})
            UNION
            SELECT m.device_id FROM access_rules r JOIN group_members m ON m.group_id=r.destination_group
            WHERE r.source_group IN ({MY_GROUPS}))
        ORDER BY d.public_key"
    ))
    .bind(id)
    .fetch_all(pool)
    .await
    .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(|(name, public_key, address, endpoint)| Peer {
            name,
            public_key,
            allowed_ips: vec![format!("{address}/32")],
            endpoint,
        })
        .collect())
}
/// Rules whose destination group includes this device, with their usable sources.
async fn inbound(pool: &PgPool, id: Uuid) -> Result<Vec<InboundRule>> {
    let rows: Vec<(String, String, Vec<String>)> = sqlx::query_as(&format!(
        "SELECT r.protocol, r.ports, array_agg(DISTINCT d.address ORDER BY d.address)
        FROM access_rules r JOIN group_members m ON m.group_id=r.source_group
        JOIN devices d ON d.id=m.device_id
        WHERE r.destination_group IN ({MY_GROUPS}) AND d.id <> $1 AND {USABLE}
        GROUP BY r.id, r.protocol, r.ports
        ORDER BY 1, 2, 3"
    ))
    .bind(id)
    .fetch_all(pool)
    .await
    .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(|(protocol, ports, sources)| InboundRule {
            sources,
            protocol,
            ports: ports
                .split(',')
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect(),
        })
        .collect())
}
fn digest_bytes(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints() {
        for s in [
            "203.0.113.10:51820",
            "node-a:51820",
            "vpn.example.org:1",
            "[2001:db8::1]:51820",
        ] {
            assert!(valid_endpoint(s), "{s}");
        }
        for s in [
            "",
            "node-a",
            "node-a:0",
            "node-a:70000",
            ":51820",
            "-a:1",
            "a b:1",
            "[nope]:1",
            "2001:db8::1:51820x",
        ] {
            assert!(!valid_endpoint(s), "{s}");
        }
    }
    #[test]
    fn hex_encoding() {
        assert_eq!(hex(&[0, 15, 255]), "000fff");
    }
}
