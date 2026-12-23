//! Device groups and access rules, the access grant.
//!
//! A rule lets members of a source group open connections to members of a
//! destination group, for one protocol and optionally a set of ports. Approval alone
//! grants nothing: two devices become peers only when a rule connects them, and the
//! destination's agent admits only the traffic its rules allow.
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::Actor;
use crate::devices::{Device, record, valid_name};
use crate::events::admin_event;
use crate::{Result, storage};

const MAX_PORT_ENTRIES: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewGroup {
    name: String,
    #[serde(default)]
    description: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewMember {
    device: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRule {
    source_group: Uuid,
    destination_group: Uuid,
    protocol: String,
    #[serde(default)]
    ports: String,
    #[serde(default)]
    description: String,
}

fn checked_description(raw: &str) -> Result<String> {
    let text = raw.trim();
    if text.chars().count() > 240 || text.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Keep the description to one line of up to 240 characters.",
        ));
    }
    Ok(text.to_owned())
}

/// Parse "22, 443, 8000-8100" into sorted, merged canonical form ("22,443,8000-8100").
/// Empty means every port.
pub fn canonical_ports(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Some(String::new());
    }
    let mut ranges = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        if a == 0 || a > b {
            return None;
        }
        ranges.push((a, b));
    }
    if ranges.len() > MAX_PORT_ENTRIES {
        return None;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last) if u32::from(a) <= u32::from(last.1) + 1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    Some(
        merged
            .iter()
            .map(|(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}-{b}")
                }
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// How a rule reads in the audit log and the console, for example "TCP 22, 443".
pub fn describe(protocol: &str, ports: &str) -> String {
    let protocol = protocol.to_ascii_uppercase();
    match (protocol.as_str(), ports) {
        ("ALL", _) => "all traffic".into(),
        ("ICMP", _) => "ICMP".into(),
        (p, "") => format!("{p}, every port"),
        (p, ports) => format!("{p} {}", ports.replace(',', ", ")),
    }
}

const GROUP_JSON: &str = "jsonb_build_object(
    'id',g.id,'name',g.name,'description',g.description,
    'created_by',g.created_by,'created_at',g.created_at,
    'members',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',d.id,'name',d.name,'state',d.state) ORDER BY d.name)
        FROM group_members m JOIN devices d ON d.id=m.device_id WHERE m.group_id=g.id),'[]'::jsonb))";

async fn group_json<'e>(executor: impl sqlx::PgExecutor<'e>, id: Uuid) -> Result<Value> {
    sqlx::query_scalar(&format!(
        "SELECT {GROUP_JSON} FROM device_groups g WHERE g.id=$1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(storage)?
    .ok_or((StatusCode::NOT_FOUND, "Group not found."))
}

/// Give a device a new revision and a history entry for a change to its access.
/// Open reviews of the device must then refresh before deciding.
async fn touch(
    tx: &mut Transaction<'_, Postgres>,
    device: Uuid,
    reason: &str,
    actor: &str,
) -> Result<()> {
    let d = sqlx::query_as::<_, Device>(
        "UPDATE devices SET revision=revision+1,updated_at=now() WHERE id=$1 RETURNING *",
    )
    .bind(device)
    .fetch_optional(&mut **tx)
    .await
    .map_err(storage)?
    .ok_or((StatusCode::NOT_FOUND, "Device not found."))?;
    record(tx, &d, Some(&d.state), reason, actor).await
}

/// Lock a group for the rest of the transaction and return its name.
async fn lock_group(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<String> {
    sqlx::query_scalar("SELECT name FROM device_groups WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(storage)?
        .ok_or((StatusCode::NOT_FOUND, "Group not found."))
}

pub async fn list_groups(State(pool): State<PgPool>) -> Result<Json<Vec<Value>>> {
    Ok(Json(
        sqlx::query_scalar(&format!(
            "SELECT {GROUP_JSON} FROM device_groups g ORDER BY g.name"
        ))
        .fetch_all(&pool)
        .await
        .map_err(storage)?,
    ))
}
pub async fn create_group(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Json(input): Json<NewGroup>,
) -> Result<(StatusCode, Json<Value>)> {
    let name = input.name.trim().to_ascii_lowercase();
    if !valid_name(&name) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Use a group name of letters, digits and inner hyphens, up to 63 characters.",
        ));
    }
    let description = checked_description(&input.description)?;
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await.map_err(storage)?;
    sqlx::query("INSERT INTO device_groups(id,name,description,created_by) VALUES ($1,$2,$3,$4)")
        .bind(id)
        .bind(&name)
        .bind(&description)
        .bind(&actor.username)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    admin_event(
        &mut *tx,
        &actor.username,
        "group.created",
        &name,
        &description,
    )
    .await?;
    let group = group_json(&mut *tx, id).await?;
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(group)))
}
pub async fn delete_group(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let name = lock_group(&mut tx, id).await?;
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_rules WHERE source_group=$1 OR destination_group=$1)",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    if used {
        return Err((
            StatusCode::CONFLICT,
            "Rules use this group. Delete those rules first.",
        ));
    }
    let members: Vec<Uuid> =
        sqlx::query_scalar("DELETE FROM group_members WHERE group_id=$1 RETURNING device_id")
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .map_err(storage)?;
    for device in &members {
        let reason = format!("Removed from group {name}: group deleted");
        touch(&mut tx, *device, &reason, &actor.username).await?;
    }
    sqlx::query("DELETE FROM device_groups WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    let detail = format!("{} member(s) removed", members.len());
    admin_event(&mut *tx, &actor.username, "group.deleted", &name, &detail).await?;
    tx.commit().await.map_err(storage)?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn add_member(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    Json(input): Json<NewMember>,
) -> Result<(StatusCode, Json<Value>)> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let name = lock_group(&mut tx, id).await?;
    let state: String = sqlx::query_scalar("SELECT state FROM devices WHERE id=$1 FOR UPDATE")
        .bind(input.device)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?
        .ok_or((StatusCode::NOT_FOUND, "Device not found."))?;
    if state == "revoked" {
        return Err((StatusCode::CONFLICT, "Revoked devices cannot join groups."));
    }
    let added = sqlx::query(
        "INSERT INTO group_members(group_id,device_id,added_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(input.device)
    .bind(&actor.username)
    .execute(&mut *tx)
    .await
    .map_err(storage)?
    .rows_affected();
    if added == 0 {
        return Err((StatusCode::CONFLICT, "This device is already in the group."));
    }
    touch(
        &mut tx,
        input.device,
        &format!("Added to group {name}"),
        &actor.username,
    )
    .await?;
    let group = group_json(&mut *tx, id).await?;
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(group)))
}
pub async fn remove_member(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path((id, device)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let name = lock_group(&mut tx, id).await?;
    let removed = sqlx::query("DELETE FROM group_members WHERE group_id=$1 AND device_id=$2")
        .bind(id)
        .bind(device)
        .execute(&mut *tx)
        .await
        .map_err(storage)?
        .rows_affected();
    if removed == 0 {
        return Err((StatusCode::NOT_FOUND, "This device is not in the group."));
    }
    touch(
        &mut tx,
        device,
        &format!("Removed from group {name}"),
        &actor.username,
    )
    .await?;
    tx.commit().await.map_err(storage)?;
    Ok(StatusCode::NO_CONTENT)
}

const RULE_JSON: &str = "jsonb_build_object(
    'id',r.id,'protocol',r.protocol,'ports',r.ports,'description',r.description,
    'created_by',r.created_by,'created_at',r.created_at,
    'source',jsonb_build_object('id',s.id,'name',s.name),
    'destination',jsonb_build_object('id',t.id,'name',t.name))";
const RULE_FROM: &str = "access_rules r JOIN device_groups s ON s.id=r.source_group
    JOIN device_groups t ON t.id=r.destination_group";

pub async fn list_rules(State(pool): State<PgPool>) -> Result<Json<Vec<Value>>> {
    Ok(Json(
        sqlx::query_scalar(&format!(
            "SELECT {RULE_JSON} FROM {RULE_FROM} ORDER BY s.name, t.name, r.protocol, r.ports"
        ))
        .fetch_all(&pool)
        .await
        .map_err(storage)?,
    ))
}
pub async fn create_rule(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Json(input): Json<NewRule>,
) -> Result<(StatusCode, Json<Value>)> {
    let protocol = input.protocol.trim().to_ascii_lowercase();
    if !matches!(protocol.as_str(), "tcp" | "udp" | "icmp" | "all") {
        return Err((
            StatusCode::BAD_REQUEST,
            "Protocol must be tcp, udp, icmp or all.",
        ));
    }
    let ports = canonical_ports(&input.ports).ok_or((
        StatusCode::BAD_REQUEST,
        "List ports from 1 to 65535 like 22, 443 or 8000-8100, up to 32 entries.",
    ))?;
    if !ports.is_empty() && !matches!(protocol.as_str(), "tcp" | "udp") {
        return Err((StatusCode::BAD_REQUEST, "Ports apply only to TCP and UDP."));
    }
    let description = checked_description(&input.description)?;
    let mut tx = pool.begin().await.map_err(storage)?;
    let source = lock_group(&mut tx, input.source_group).await?;
    let destination = lock_group(&mut tx, input.destination_group).await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO access_rules(id,source_group,destination_group,protocol,ports,description,created_by)
        VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(input.source_group)
    .bind(input.destination_group)
    .bind(&protocol)
    .bind(&ports)
    .bind(&description)
    .bind(&actor.username)
    .execute(&mut *tx)
    .await
    .map_err(storage)?;
    let subject = format!("{source} → {destination}");
    admin_event(
        &mut *tx,
        &actor.username,
        "rule.created",
        &subject,
        &describe(&protocol, &ports),
    )
    .await?;
    let rule: Value = sqlx::query_scalar(&format!(
        "SELECT {RULE_JSON} FROM {RULE_FROM} WHERE r.id=$1"
    ))
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(rule)))
}
pub async fn delete_rule(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = pool.begin().await.map_err(storage)?;
    let deleted: Option<(String, String, String, String)> = sqlx::query_as(
        "DELETE FROM access_rules r USING device_groups s, device_groups t
        WHERE r.id=$1 AND s.id=r.source_group AND t.id=r.destination_group
        RETURNING s.name, t.name, r.protocol, r.ports",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(storage)?;
    let (source, destination, protocol, ports) =
        deleted.ok_or((StatusCode::NOT_FOUND, "Rule not found."))?;
    admin_event(
        &mut *tx,
        &actor.username,
        "rule.deleted",
        &format!("{source} → {destination}"),
        &describe(&protocol, &ports),
    )
    .await?;
    tx.commit().await.map_err(storage)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ports_are_canonical() {
        assert_eq!(canonical_ports("").as_deref(), Some(""));
        assert_eq!(canonical_ports(" 443, 22 ").as_deref(), Some("22,443"));
        assert_eq!(
            canonical_ports("8000-8100,8050-8200,8201,22").as_deref(),
            Some("22,8000-8201")
        );
        assert_eq!(canonical_ports("80-80").as_deref(), Some("80"));
        for bad in [
            "0",
            "65536",
            "90-80",
            "a",
            "22,",
            "1-2-3",
            &"1,".repeat(33)[..65],
        ] {
            assert_eq!(canonical_ports(bad), None, "{bad}");
        }
    }
    #[test]
    fn rules_read_naturally() {
        assert_eq!(describe("tcp", "22,443"), "TCP 22, 443");
        assert_eq!(describe("udp", ""), "UDP, every port");
        assert_eq!(describe("icmp", ""), "ICMP");
        assert_eq!(describe("all", ""), "all traffic");
    }
}
