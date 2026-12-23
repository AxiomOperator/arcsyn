//! Device registry, review decisions, enrollment keys and the audit log.
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::{Actor, digest, random_token, session_actor};
use crate::network::{self, DEVICE_TOKEN_PREFIX, Network};
use crate::{Result, storage};

/// How long an enrollment key stays usable.
pub const KEY_TTL_HOURS: i32 = 24;

#[derive(FromRow, Serialize)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub public_key: Option<String>,
    pub state: String,
    pub revision: i32,
    /// Username of the account that enrolled the device from the agent, if any.
    #[sqlx(default)]
    pub owner: Option<String>,
    /// Overlay address, assigned on first approval and never reused.
    pub address: Option<String>,
    /// Where peers can reach the device, as last reported by its agent.
    pub endpoint: Option<String>,
    /// When the agent last fetched its configuration. Only filled in by list queries.
    #[sqlx(default)]
    #[serde(rename = "last_seen")]
    pub seen_at: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    name: String,
    /// Omit to issue an enrollment key instead of recording a key by hand.
    #[serde(default)]
    public_key: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    revision: i32,
    state: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)] // Field names are the JSON contract.
pub struct Enrollment {
    /// Single-use key from an administrator. Without it, a signed-in session is required.
    #[serde(default)]
    enrollment_key: Option<String>,
    /// Device name, used only when enrolling with a session.
    #[serde(default)]
    name: Option<String>,
    public_key: String,
}

pub fn permitted(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("pending" | "quarantined", "approved")
            | ("approved", "quarantined")
            | (
                "enrolling" | "pending" | "approved" | "quarantined",
                "revoked"
            )
    )
}
pub fn valid_key(s: &str) -> bool {
    STANDARD
        .decode(s)
        .is_ok_and(|b| b.len() == 32 && b.iter().any(|&v| v != 0) && STANDARD.encode(b) == s)
}
pub fn valid_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn checked_key(raw: &str) -> Result<&str> {
    // Pasted keys often carry a trailing newline or space.
    let key = raw.trim();
    if valid_key(key) {
        Ok(key)
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "Use a base64-encoded 32-byte public key.",
        ))
    }
}
fn checked_name(raw: &str) -> Result<String> {
    let name = raw.trim().to_ascii_lowercase();
    if valid_name(&name) {
        Ok(name)
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "Use a hostname label: letters, digits and inner hyphens, up to 63 characters.",
        ))
    }
}
fn with_key(device: &Device, key: &str, expires_at: &str) -> Value {
    let mut value = json!(device);
    value["enrollment_key"] = json!(key);
    value["expires_at"] = json!(expires_at);
    value
}
pub(crate) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    d: &Device,
    old: Option<&str>,
    reason: &str,
    actor: &str,
) -> Result<()> {
    sqlx::query(
        "WITH new_event AS (
        INSERT INTO audit_events(id,device_id,revision,actor,prior_state,state,reason)
        VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id)
        INSERT INTO outbox(event_id) SELECT id FROM new_event",
    )
    .bind(Uuid::new_v4())
    .bind(d.id)
    .bind(d.revision)
    .bind(actor)
    .bind(old)
    .bind(&d.state)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(storage)?;
    Ok(())
}
/// Replace any outstanding key for the device with a fresh one. Returns the key and its expiry.
async fn issue_key(
    tx: &mut Transaction<'_, Postgres>,
    device: Uuid,
    actor: &str,
) -> Result<(String, String)> {
    sqlx::query(
        "UPDATE enrollment_keys SET revoked_at=now()
        WHERE device_id=$1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(device)
    .execute(&mut **tx)
    .await
    .map_err(storage)?;
    let key = format!("mce_{}", random_token());
    let expires_at: String = sqlx::query_scalar(
        "INSERT INTO enrollment_keys(key_hash,device_id,created_by,expires_at)
        VALUES ($1,$2,$3,now() + make_interval(hours => $4))
        RETURNING to_json(expires_at)#>>'{}'",
    )
    .bind(digest(&key))
    .bind(device)
    .bind(actor)
    .bind(KEY_TTL_HOURS)
    .fetch_one(&mut **tx)
    .await
    .map_err(storage)?;
    Ok((key, expires_at))
}
pub async fn register(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Json(input): Json<Registration>,
) -> Result<(StatusCode, Json<Value>)> {
    let name = checked_name(&input.name)?;
    let key = match input.public_key.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(checked_key(raw)?),
    };
    let mut tx = pool.begin().await.map_err(storage)?;
    let d = sqlx::query_as::<_, Device>(
        "INSERT INTO devices(id,name,public_key,state) VALUES($1,$2,$3,$4) RETURNING *",
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(key)
    .bind(if key.is_some() {
        "pending"
    } else {
        "enrolling"
    })
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    let body = if key.is_some() {
        record(&mut tx, &d, None, "Added for review", &actor.username).await?;
        json!(d)
    } else {
        record(
            &mut tx,
            &d,
            None,
            "Created; awaiting enrollment",
            &actor.username,
        )
        .await?;
        let (key, expires_at) = issue_key(&mut tx, d.id, &actor.username).await?;
        with_key(&d, &key, &expires_at)
    };
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(body)))
}
pub async fn decide(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    State(net): State<Network>,
    Path(id): Path<Uuid>,
    Json(change): Json<Change>,
) -> Result<Json<Device>> {
    let reason = change.reason.trim();
    if !(1..=240).contains(&reason.chars().count()) || reason.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Enter a reason between 1 and 240 characters.",
        ));
    }
    let mut tx = pool.begin().await.map_err(storage)?;
    let current = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?
        .ok_or((StatusCode::NOT_FOUND, "Device not found."))?;
    if current.revision != change.revision || !permitted(&current.state, &change.state) {
        return Err((
            StatusCode::CONFLICT,
            "State changed or action unavailable. Refresh and review.",
        ));
    }
    if change.state == "approved" && current.address.is_none() {
        network::allocate(&mut tx, id, &net).await?;
    }
    let d = sqlx::query_as::<_, Device>(
        "UPDATE devices SET state=$1,revision=revision+1,updated_at=now() WHERE id=$2 RETURNING *",
    )
    .bind(change.state)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    if d.state == "revoked" {
        sqlx::query(
            "UPDATE enrollment_keys SET revoked_at=now()
            WHERE device_id=$1 AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    }
    record(&mut tx, &d, Some(&current.state), reason, &actor.username).await?;
    tx.commit().await.map_err(storage)?;
    Ok(Json(d))
}
/// Issue a replacement enrollment key for a device that has not enrolled yet.
pub async fn reissue_key(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let current = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?
        .ok_or((StatusCode::NOT_FOUND, "Device not found."))?;
    if current.state != "enrolling" {
        return Err((
            StatusCode::CONFLICT,
            "This device has already enrolled or was revoked.",
        ));
    }
    let d = sqlx::query_as::<_, Device>(
        "UPDATE devices SET revision=revision+1,updated_at=now() WHERE id=$1 RETURNING *",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    record(
        &mut tx,
        &d,
        Some("enrolling"),
        "Enrollment key reissued",
        &actor.username,
    )
    .await?;
    let (key, expires_at) = issue_key(&mut tx, id, &actor.username).await?;
    tx.commit().await.map_err(storage)?;
    Ok(Json(with_key(&d, &key, &expires_at)))
}
/// Called by the agent. Authenticated by a single-use enrollment key or a signed-in session.
pub async fn enroll(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<Enrollment>,
) -> Result<(StatusCode, Json<Value>)> {
    let public_key = checked_key(&input.public_key)?;
    // The device's own credential for fetching its configuration. Shown once; stored as a digest.
    let device_token = format!("{DEVICE_TOKEN_PREFIX}{}", random_token());
    let mut tx = pool.begin().await.map_err(storage)?;
    let d = if let Some(key) = input.enrollment_key {
        let device: Option<Uuid> = sqlx::query_scalar(
            "SELECT k.device_id FROM enrollment_keys k JOIN devices d ON d.id=k.device_id
            WHERE k.key_hash=$1 AND k.used_at IS NULL AND k.revoked_at IS NULL
              AND k.expires_at > now() AND d.state='enrolling'
            FOR UPDATE OF k, d",
        )
        .bind(digest(key.trim()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let device = device.ok_or((
            StatusCode::UNAUTHORIZED,
            "This enrollment key is invalid, expired or already used. Ask an administrator for a new one.",
        ))?;
        sqlx::query("UPDATE enrollment_keys SET used_at=now() WHERE key_hash=$1")
            .bind(digest(key.trim()))
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        let d = sqlx::query_as::<_, Device>(
            "UPDATE devices SET public_key=$1,token_hash=$3,state='pending',revision=revision+1,updated_at=now()
            WHERE id=$2 RETURNING *",
        )
        .bind(public_key)
        .bind(device)
        .bind(digest(&device_token))
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
        record(
            &mut tx,
            &d,
            Some("enrolling"),
            "Enrolled with an enrollment key",
            "enrollment-key",
        )
        .await?;
        d
    } else {
        let actor = session_actor(&pool, &headers).await?.ok_or((
            StatusCode::UNAUTHORIZED,
            "Sign in or provide an enrollment key.",
        ))?;
        let name = checked_name(input.name.as_deref().unwrap_or_default())?;
        let mut d = sqlx::query_as::<_, Device>(
            "INSERT INTO devices(id,name,public_key,owner_id,token_hash) VALUES($1,$2,$3,$4,$5) RETURNING *",
        )
        .bind(Uuid::new_v4())
        .bind(name)
        .bind(public_key)
        .bind(actor.id)
        .bind(digest(&device_token))
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
        let reason = format!("Enrolled from the agent by {}", actor.username);
        record(&mut tx, &d, None, &reason, &actor.username).await?;
        d.owner = Some(actor.username);
        d
    };
    tx.commit().await.map_err(storage)?;
    let mut body = json!(d);
    body["device_token"] = json!(device_token);
    Ok((StatusCode::CREATED, Json(body)))
}
pub async fn list(State(pool): State<PgPool>) -> Result<Json<Vec<Device>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT d.*, u.username AS owner, to_json(d.last_seen)#>>'{}' AS seen_at FROM devices d LEFT JOIN users u ON u.id=d.owner_id
            ORDER BY d.updated_at DESC, d.id",
        )
        .fetch_all(&pool)
        .await
        .map_err(storage)?,
    ))
}
pub async fn mine(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
) -> Result<Json<Vec<Device>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT d.*, u.username AS owner, to_json(d.last_seen)#>>'{}' AS seen_at FROM devices d JOIN users u ON u.id=d.owner_id
            WHERE d.owner_id=$1 ORDER BY d.updated_at DESC, d.id",
        )
        .bind(actor.id)
        .fetch_all(&pool)
        .await
        .map_err(storage)?,
    ))
}
pub async fn audit(State(pool): State<PgPool>) -> Result<Json<Value>> {
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(e) || jsonb_build_object('name',d.name)
        FROM audit_events e JOIN devices d ON e.device_id=d.id
        ORDER BY e.occurred_at DESC, e.revision DESC, e.id LIMIT 200",
    )
    .fetch_all(&pool)
    .await
    .map_err(storage)?;
    Ok(Json(json!(rows)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_revocation() {
        for s in ["enrolling", "pending", "approved", "quarantined", "revoked"] {
            assert!(!permitted("revoked", s));
        }
    }
    #[test]
    fn no_shortcuts() {
        assert!(!permitted("pending", "quarantined"));
        assert!(!permitted("pending", "pending"));
        assert!(!permitted("approved", "pending"));
        assert!(!permitted("approved", "approved"));
        assert!(permitted("quarantined", "approved"));
        assert!(permitted("pending", "revoked"));
        // Only enrollment moves a device out of enrolling, apart from revocation.
        assert!(!permitted("enrolling", "approved"));
        assert!(!permitted("enrolling", "pending"));
        assert!(permitted("enrolling", "revoked"));
    }
    #[test]
    fn labels() {
        assert!(valid_name("lab-1"));
        for s in ["", "-a", "a-", "a.b", "a b", "<a>"] {
            assert!(!valid_name(s));
        }
    }
    #[test]
    fn key_format() {
        assert!(!valid_key("x"));
        assert!(!valid_key(&STANDARD.encode([0; 32])));
        assert!(valid_key(&STANDARD.encode([1; 32])));
        assert!(!valid_key(&format!("{} ", STANDARD.encode([1; 32]))));
    }
}
