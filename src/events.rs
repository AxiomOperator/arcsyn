//! The audit log. Device history lives in `audit_events` (one entry per device
//! revision); everything else an administrator should be able to trace (accounts,
//! sign-ins, groups and access rules) is an `admin_events` entry. Both are written in
//! the same transaction as the change they describe, with an outbox row for delivery.
use axum::{Json, extract::State};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{Result, storage};

/// Actor recorded for changes the server makes on its own, such as bootstrap.
pub const SYSTEM: &str = "system";

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// Record an administrative event. One statement, so it works on a pool or a transaction.
pub async fn admin_event<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    actor: &str,
    action: &str,
    subject: &str,
    detail: &str,
) -> Result<()> {
    sqlx::query(
        "WITH new_event AS (
        INSERT INTO admin_events(id,actor,action,subject,detail) VALUES ($1,$2,$3,$4,$5) RETURNING id)
        INSERT INTO admin_outbox(event_id) SELECT id FROM new_event",
    )
    .bind(Uuid::new_v4())
    .bind(clip(actor, 64))
    .bind(action)
    .bind(clip(subject, 64))
    .bind(clip(detail, 240))
    .execute(executor)
    .await
    .map_err(storage)?;
    Ok(())
}

/// The latest 200 entries of both kinds, newest first. Device entries have
/// `"kind": "device"`; the rest have `"kind": "admin"` with action, subject and detail.
pub async fn audit(State(pool): State<PgPool>) -> Result<Json<Value>> {
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT entry FROM (
            SELECT e.occurred_at, to_jsonb(e) || jsonb_build_object('kind','device','name',d.name) AS entry
            FROM audit_events e JOIN devices d ON e.device_id=d.id
            UNION ALL
            SELECT a.occurred_at, to_jsonb(a) || jsonb_build_object('kind','admin') FROM admin_events a
        ) entries
        ORDER BY occurred_at DESC, (entry->>'revision')::int DESC NULLS LAST, entry->>'id' LIMIT 200",
    )
    .fetch_all(&pool)
    .await
    .map_err(storage)?;
    Ok(Json(Value::Array(rows)))
}
