//! The audit log. Device history lives in `audit_events` (one entry per device
//! revision); everything else an administrator should be able to trace (accounts,
//! sign-ins, groups and access rules) is an `admin_events` entry. Both are written in
//! the same transaction as the change they describe, with an outbox row for delivery.
use axum::{Json, extract::State};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::network::Network;
use crate::{Result, storage};

/// Days of activity `stats` reports, ending today (UTC).
const STATS_DAYS: i32 = 14;
/// An agent counts as online when it checked in within this many refresh intervals.
const ONLINE_INTERVALS: i32 = 3;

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

/// Counts for the console's overview charts: audit activity per UTC day for the
/// last 14 days, and how recently non-revoked devices' agents checked in.
pub async fn stats(State(pool): State<PgPool>, State(net): State<Network>) -> Result<Json<Value>> {
    let online_seconds = i32::try_from(net.refresh_seconds)
        .unwrap_or(i32::MAX / ONLINE_INTERVALS)
        .saturating_mul(ONLINE_INTERVALS);
    let stats: Value = sqlx::query_scalar(
        "WITH days AS (
            SELECT generate_series(today - ($1 - 1), today, interval '1 day')::date AS day
            FROM (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t
        ), admin AS (
            SELECT (occurred_at AT TIME ZONE 'UTC')::date AS day, action FROM admin_events
            WHERE occurred_at >= now() - make_interval(days => $1 + 1)
        ), device AS (
            SELECT (occurred_at AT TIME ZONE 'UTC')::date AS day FROM audit_events
            WHERE occurred_at >= now() - make_interval(days => $1 + 1)
        )
        SELECT jsonb_build_object(
            'days', $1,
            'online_window_seconds', $2,
            'activity', (SELECT jsonb_agg(jsonb_build_object(
                'day', to_char(d.day, 'YYYY-MM-DD'),
                'device_changes', (SELECT count(*) FROM device e WHERE e.day = d.day),
                'access_changes', (SELECT count(*) FROM admin a WHERE a.day = d.day
                    AND (a.action LIKE 'group.%' OR a.action LIKE 'rule.%')),
                'account_changes', (SELECT count(*) FROM admin a WHERE a.day = d.day AND a.action LIKE 'user.%'),
                'sign_ins', (SELECT count(*) FROM admin a WHERE a.day = d.day AND a.action = 'sign_in.succeeded'),
                'failed_sign_ins', (SELECT count(*) FROM admin a WHERE a.day = d.day
                    AND a.action IN ('sign_in.failed', 'sign_in.locked'))
            ) ORDER BY d.day) FROM days d),
            'agents', (SELECT jsonb_build_object(
                'online', count(*) FILTER (WHERE last_seen > now() - make_interval(secs => $2)),
                'stale', count(*) FILTER (WHERE last_seen <= now() - make_interval(secs => $2)),
                'never', count(*) FILTER (WHERE last_seen IS NULL))
                FROM devices WHERE state <> 'revoked' AND public_key IS NOT NULL)
        )",
    )
    .bind(STATS_DAYS)
    .bind(online_seconds)
    .fetch_one(&pool)
    .await
    .map_err(storage)?;
    Ok(Json(stats))
}
