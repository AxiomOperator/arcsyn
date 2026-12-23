//! Overlay addressing, peerings (the minimal access grant) and the desired state
//! that agents fetch with their device credential.
//!
//! Approval alone gives a device an address but no peers. An administrator must
//! also peer two devices before either appears in the other's configuration.
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::{Actor, digest};
use crate::devices::{Device, record};
use crate::{Result, storage};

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

#[derive(Serialize, FromRow)]
pub struct PeerSummary {
    id: Uuid,
    name: String,
    state: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPeering {
    peer: Uuid,
}

async fn peers_of(pool: &PgPool, id: Uuid) -> Result<Vec<PeerSummary>> {
    sqlx::query_as(
        "SELECT d.id, d.name, d.state FROM peerings p
        JOIN devices d ON d.id = CASE WHEN p.a=$1 THEN p.b ELSE p.a END
        WHERE p.a=$1 OR p.b=$1 ORDER BY d.name",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .map_err(storage)
}
/// Lock both devices in a stable order so concurrent peering changes cannot deadlock.
async fn lock_pair(
    tx: &mut Transaction<'_, Postgres>,
    a: Uuid,
    b: Uuid,
) -> Result<(Device, Device)> {
    if a == b {
        return Err((StatusCode::BAD_REQUEST, "A device cannot peer with itself."));
    }
    let rows: Vec<Device> =
        sqlx::query_as("SELECT * FROM devices WHERE id IN ($1,$2) ORDER BY id FOR UPDATE")
            .bind(a)
            .bind(b)
            .fetch_all(&mut **tx)
            .await
            .map_err(storage)?;
    let mut rows = rows.into_iter();
    match (rows.next(), rows.next()) {
        (Some(x), Some(y)) if x.id == a => Ok((x, y)),
        (Some(x), Some(y)) => Ok((y, x)),
        _ => Err((StatusCode::NOT_FOUND, "Device not found.")),
    }
}
/// Record a peering change on both devices. Each gets a new revision, so open
/// reviews of either device must refresh before deciding.
async fn record_pair(
    tx: &mut Transaction<'_, Postgres>,
    pair: (&Device, &Device),
    verb: &str,
    actor: &str,
) -> Result<()> {
    for (device, other) in [(pair.0, pair.1), (pair.1, pair.0)] {
        let bumped = sqlx::query_as::<_, Device>(
            "UPDATE devices SET revision=revision+1,updated_at=now() WHERE id=$1 RETURNING *",
        )
        .bind(device.id)
        .fetch_one(&mut **tx)
        .await
        .map_err(storage)?;
        let reason = format!("Peering with {} {verb}", other.name);
        record(tx, &bumped, Some(&device.state), &reason, actor).await?;
    }
    Ok(())
}
pub async fn list_peers(
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<PeerSummary>>> {
    Ok(Json(peers_of(&pool, id).await?))
}
pub async fn add_peer(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    Json(input): Json<NewPeering>,
) -> Result<(StatusCode, Json<Vec<PeerSummary>>)> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let (device, peer) = lock_pair(&mut tx, id, input.peer).await?;
    if device.state == "revoked" || peer.state == "revoked" {
        return Err((StatusCode::CONFLICT, "Revoked devices cannot be peered."));
    }
    let inserted = sqlx::query(
        "INSERT INTO peerings(a,b,created_by) VALUES (LEAST($1,$2), GREATEST($1,$2), $3)
        ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(input.peer)
    .bind(&actor.username)
    .execute(&mut *tx)
    .await
    .map_err(storage)?
    .rows_affected();
    if inserted == 0 {
        return Err((StatusCode::CONFLICT, "These devices are already peered."));
    }
    record_pair(&mut tx, (&device, &peer), "added", &actor.username).await?;
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(peers_of(&pool, id).await?)))
}
pub async fn remove_peer(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path((id, peer)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let (device, other) = lock_pair(&mut tx, id, peer).await?;
    let removed = sqlx::query("DELETE FROM peerings WHERE a=LEAST($1,$2) AND b=GREATEST($1,$2)")
        .bind(id)
        .bind(peer)
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected();
    if removed == 0 {
        return Err((StatusCode::NOT_FOUND, "These devices are not peered."));
    }
    record_pair(&mut tx, (&device, &other), "removed", &actor.username).await?;
    tx.commit().await.map_err(storage)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    /// Where peers can reach this device, as host:port. Omit if peers must wait for it to connect.
    #[serde(default)]
    endpoint: Option<String>,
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
#[derive(Serialize)]
struct DesiredState {
    interface: Option<Interface>,
    peers: Vec<Peer>,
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
/// and returns its desired state. Only approved devices get an interface, and their
/// peers are only approved devices they are peered with.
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
    let desired = match (&device.state[..], &device.address) {
        ("approved", Some(address)) => {
            let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
                "SELECT d.name, d.public_key, d.address, d.endpoint FROM peerings p
                JOIN devices d ON d.id = CASE WHEN p.a=$1 THEN p.b ELSE p.a END
                WHERE (p.a=$1 OR p.b=$1) AND d.state='approved'
                  AND d.address IS NOT NULL AND d.public_key IS NOT NULL
                ORDER BY d.public_key",
            )
            .bind(device.id)
            .fetch_all(&pool)
            .await
            .map_err(storage)?;
            DesiredState {
                interface: Some(Interface {
                    address: format!("{address}/{}", net.prefix_len),
                }),
                peers: rows
                    .into_iter()
                    .map(|(name, public_key, address, endpoint)| Peer {
                        name,
                        public_key,
                        allowed_ips: vec![format!("{address}/32")],
                        endpoint,
                    })
                    .collect(),
            }
        }
        _ => DesiredState {
            interface: None,
            peers: Vec::new(),
        },
    };
    let bytes = serde_json::to_vec(&desired).expect("serialize desired state");
    let version = hex(&digest_bytes(&bytes)[..8]);
    let mut body = json!(desired);
    body["device"] = json!({"id": device.id, "name": device.name, "state": device.state});
    body["version"] = json!(version);
    body["refresh_seconds"] = json!(net.refresh_seconds);
    body["expires_in_seconds"] = json!(net.ttl_seconds);
    Ok(Json(body))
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
