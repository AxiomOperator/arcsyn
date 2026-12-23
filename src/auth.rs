//! User accounts, password sign-in and server-side sessions. The admin UI and the
//! agent share this flow: POST /api/login returns a bearer session token.
use std::sync::LazyLock;

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Extension, Json,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::events::{SYSTEM, admin_event};
use crate::{Failure, Result, storage};

pub const SESSION_HOURS: i32 = 12;
/// Sign-in attempts allowed per username within the window before it is blocked.
const MAX_ATTEMPTS: i64 = 5;
const LOCKOUT_MINUTES: i32 = 15;
const USER_JSON: &str = "jsonb_build_object('id',id,'username',username,'role',role,'disabled',disabled,'created_at',created_at)";

/// The signed-in account, inserted into request extensions by `require_session`.
#[derive(Clone, Debug)]
pub struct Actor {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    token_hash: Vec<u8>,
}

/// 256 random bits, URL-safe. Used for session tokens and enrollment keys.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
/// Tokens are stored only as SHA-256 digests. They carry 256 bits of entropy, so a
/// fast hash is sufficient; passwords use Argon2id instead.
pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}
pub fn valid_username(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
pub fn valid_password(s: &str) -> bool {
    (12..=128).contains(&s.chars().count())
}
fn checked_password(s: &str) -> Result<()> {
    if valid_password(s) {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "Use a password of 12 to 128 characters.",
        ))
    }
}
pub async fn hash_password(password: String) -> Result<String> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
    })
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "Could not hash the password.",
    ))
}
async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).is_ok_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
    })
    .await
    .unwrap_or(false)
}
/// Verified against when the username does not exist, so both cases take similar time.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password(b"unused", &SaltString::generate(&mut OsRng))
        .expect("Hash placeholder password")
        .to_string()
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    username: String,
    password: String,
}
#[derive(Serialize)]
pub struct Me {
    username: String,
    role: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    username: String,
    password: String,
    role: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserChange {
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

pub async fn login(
    State(pool): State<PgPool>,
    Json(input): Json<Credentials>,
) -> Result<Json<Value>> {
    let username = input.username.trim().to_ascii_lowercase();
    // Count the attempt before checking the password, so parallel guesses count too.
    // Kept in the database, so the limit survives restarts.
    let attempt: i64 =
        sqlx::query_scalar("INSERT INTO sign_in_attempts(username) VALUES ($1) RETURNING id")
            .bind(&username)
            .fetch_one(&pool)
            .await
            .map_err(storage)?;
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sign_in_attempts
        WHERE username=$1 AND attempted_at > now() - make_interval(mins => $2)",
    )
    .bind(&username)
    .bind(LOCKOUT_MINUTES)
    .fetch_one(&pool)
    .await
    .map_err(storage)?;
    if recent > MAX_ATTEMPTS {
        // Refused attempts do not extend the block.
        sqlx::query("DELETE FROM sign_in_attempts WHERE id=$1")
            .bind(attempt)
            .execute(&pool)
            .await
            .map_err(storage)?;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Wait 15 minutes and try again.",
        ));
    }
    let row: Option<(Uuid, String, String, bool)> =
        sqlx::query_as("SELECT id,password_hash,role,disabled FROM users WHERE username=$1")
            .bind(&username)
            .fetch_optional(&pool)
            .await
            .map_err(storage)?;
    let (account, failure) = if let Some((id, hash, role, disabled)) = row {
        let verified = verify_password(input.password, hash).await;
        match (verified, disabled) {
            (true, false) => (Some((id, role)), ""),
            (true, true) => (None, "The account is disabled."),
            (false, _) => (None, "Incorrect password."),
        }
    } else {
        verify_password(input.password, DUMMY_HASH.clone()).await;
        (None, "")
    };
    let Some((id, role)) = account else {
        eprintln!("Failed sign-in for {username:?}");
        sqlx::query(
            "DELETE FROM sign_in_attempts WHERE attempted_at < now() - make_interval(mins => $1)",
        )
        .bind(LOCKOUT_MINUTES)
        .execute(&pool)
        .await
        .map_err(storage)?;
        // Audit only existing accounts: unknown names are attacker-chosen text.
        if !failure.is_empty() {
            admin_event(&pool, "anonymous", "sign_in.failed", &username, failure).await?;
            if recent == MAX_ATTEMPTS {
                admin_event(
                    &pool,
                    SYSTEM,
                    "sign_in.locked",
                    &username,
                    "Blocked for 15 minutes after 5 failed attempts.",
                )
                .await?;
            }
        }
        return Err((StatusCode::UNAUTHORIZED, "Incorrect username or password."));
    };
    let mut tx = pool.begin().await.map_err(storage)?;
    sqlx::query("DELETE FROM sign_in_attempts WHERE username=$1")
        .bind(&username)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    let token = random_token();
    let expires_at: String = sqlx::query_scalar(
        "INSERT INTO sessions(token_hash,user_id,expires_at)
        VALUES ($1,$2,now() + make_interval(hours => $3))
        RETURNING to_json(expires_at)#>>'{}'",
    )
    .bind(digest(&token))
    .bind(id)
    .bind(SESSION_HOURS)
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    admin_event(&mut *tx, &username, "sign_in.succeeded", &username, "").await?;
    tx.commit().await.map_err(storage)?;
    Ok(Json(json!({
        "token": token,
        "expires_at": expires_at,
        "user": Me { username, role },
    })))
}
/// The account behind the request's bearer session token, if it is valid.
pub async fn session_actor(pool: &PgPool, headers: &HeaderMap) -> Result<Option<Actor>> {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return Ok(None);
    };
    let token_hash = digest(token);
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id
        WHERE s.token_hash=$1 AND s.expires_at > now() AND NOT u.disabled",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await
    .map_err(storage)?;
    Ok(row.map(|(id, username, role)| Actor {
        id,
        username,
        role,
        token_hash,
    }))
}
pub async fn require_session(
    State(pool): State<PgPool>,
    mut req: Request,
    next: Next,
) -> std::result::Result<Response, Failure> {
    let Some(actor) = session_actor(&pool, req.headers()).await? else {
        eprintln!(
            "Rejected unauthenticated request: {} {}",
            req.method(),
            req.uri().path()
        );
        return Err((StatusCode::UNAUTHORIZED, "Sign in to continue."));
    };
    req.extensions_mut().insert(actor);
    Ok(next.run(req).await)
}
pub async fn require_admin(
    Extension(actor): Extension<Actor>,
    req: Request,
    next: Next,
) -> std::result::Result<Response, Failure> {
    if actor.role != "admin" {
        eprintln!(
            "Denied {} {} to non-administrator {:?}",
            req.method(),
            req.uri().path(),
            actor.username
        );
        return Err((StatusCode::FORBIDDEN, "Administrator role required."));
    }
    Ok(next.run(req).await)
}
pub async fn logout(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
) -> Result<StatusCode> {
    let mut tx = pool.begin().await.map_err(storage)?;
    sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
        .bind(&actor.token_hash)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    admin_event(
        &mut *tx,
        &actor.username,
        "session.signed_out",
        &actor.username,
        "",
    )
    .await?;
    tx.commit().await.map_err(storage)?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn me(Extension(actor): Extension<Actor>) -> Json<Me> {
    Json(Me {
        username: actor.username,
        role: actor.role,
    })
}
pub async fn list_users(State(pool): State<PgPool>) -> Result<Json<Vec<Value>>> {
    Ok(Json(
        sqlx::query_scalar(&format!("SELECT {USER_JSON} FROM users ORDER BY username"))
            .fetch_all(&pool)
            .await
            .map_err(storage)?,
    ))
}
/// Insert an account. Shared by the API, startup bootstrap and tests. Callers record
/// the audit event, in the same transaction when they have one.
pub async fn insert_user<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    username: &str,
    password: &str,
    role: &str,
) -> Result<Value> {
    if !valid_username(username) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Use a username of 3 to 32 lowercase letters, digits, dots, hyphens or underscores.",
        ));
    }
    checked_password(password)?;
    if !matches!(role, "admin" | "user") {
        return Err((StatusCode::BAD_REQUEST, "Role must be admin or user."));
    }
    let hash = hash_password(password.to_owned()).await?;
    sqlx::query_scalar(&format!(
        "INSERT INTO users(id,username,password_hash,role) VALUES ($1,$2,$3,$4) RETURNING {USER_JSON}"
    ))
    .bind(Uuid::new_v4())
    .bind(username)
    .bind(hash)
    .bind(role)
    .fetch_one(executor)
    .await
    .map_err(storage)
}
pub async fn create_user(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<Value>)> {
    let username = input.username.trim().to_ascii_lowercase();
    let mut tx = pool.begin().await.map_err(storage)?;
    let user = insert_user(&mut *tx, &username, &input.password, &input.role).await?;
    let detail = format!("Role {}", input.role);
    admin_event(
        &mut *tx,
        &actor.username,
        "user.created",
        &username,
        &detail,
    )
    .await?;
    tx.commit().await.map_err(storage)?;
    Ok((StatusCode::CREATED, Json(user)))
}
pub async fn update_user(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    Json(change): Json<UserChange>,
) -> Result<Json<Value>> {
    if change.disabled.is_none() && change.password.is_none() {
        return Err((StatusCode::BAD_REQUEST, "Nothing to change."));
    }
    if change.disabled == Some(true) && id == actor.id {
        return Err((StatusCode::CONFLICT, "You cannot disable your own account."));
    }
    let hash = match change.password {
        Some(password) => {
            checked_password(&password)?;
            Some(hash_password(password).await?)
        }
        None => None,
    };
    let mut tx = pool.begin().await.map_err(storage)?;
    let user: Value = sqlx::query_scalar(&format!(
        "UPDATE users SET disabled=COALESCE($2,disabled), password_hash=COALESCE($3,password_hash)
        WHERE id=$1 RETURNING {USER_JSON}"
    ))
    .bind(id)
    .bind(change.disabled)
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(storage)?
    .ok_or((StatusCode::NOT_FOUND, "User not found."))?;
    if change.disabled == Some(true) || hash.is_some() {
        // End the account's other sessions. The caller keeps the session making this request.
        sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2")
            .bind(id)
            .bind(&actor.token_hash)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
    }
    let subject = user["username"].as_str().unwrap_or_default();
    if let Some(disabled) = change.disabled {
        let (action, detail) = if disabled {
            ("user.disabled", "Its sessions were ended.")
        } else {
            ("user.enabled", "")
        };
        admin_event(&mut *tx, &actor.username, action, subject, detail).await?;
    }
    if hash.is_some() {
        admin_event(
            &mut *tx,
            &actor.username,
            "user.password_reset",
            subject,
            "Its other sessions were ended.",
        )
        .await?;
    }
    tx.commit().await.map_err(storage)?;
    Ok(Json(user))
}
/// Create the first administrator from `LAB_ADMIN_USERNAME` and `LAB_ADMIN_PASSWORD`
/// when the database has no accounts.
pub async fn bootstrap(pool: &PgPool) {
    LazyLock::force(&DUMMY_HASH);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(pool)
        .await
        .expect("Count users");
    let password = std::env::var("LAB_ADMIN_PASSWORD").ok();
    if existing > 0 {
        if password.is_some() {
            println!(
                "Accounts exist. LAB_ADMIN_PASSWORD is only used to create the first administrator."
            );
        }
        return;
    }
    let username = std::env::var("LAB_ADMIN_USERNAME").unwrap_or_else(|_| "admin".into());
    let password = password.expect("Set LAB_ADMIN_PASSWORD to create the first administrator");
    let created = async {
        let mut tx = pool.begin().await.map_err(storage)?;
        insert_user(&mut *tx, &username, &password, "admin").await?;
        admin_event(
            &mut *tx,
            SYSTEM,
            "user.created",
            &username,
            "First administrator, from LAB_ADMIN_PASSWORD",
        )
        .await?;
        tx.commit().await.map_err(storage)
    };
    match created.await {
        Ok(()) => println!("Created administrator account {username:?}."),
        Err((_, message)) => panic!("Could not create the first administrator: {message}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usernames() {
        for s in ["admin", "j.doe", "a_b-c", "007"] {
            assert!(valid_username(s), "{s}");
        }
        for s in [
            "ab",
            "Admin",
            "-lead",
            ".lead",
            "a b",
            "a@b",
            &"a".repeat(33),
        ] {
            assert!(!valid_username(s), "{s}");
        }
    }
    #[test]
    fn passwords() {
        assert!(!valid_password("short"));
        assert!(valid_password("twelve chars"));
        assert!(!valid_password(&"x".repeat(129)));
    }
    #[test]
    fn tokens_are_distinct_and_hashed() {
        let (a, b) = (random_token(), random_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(digest(&a).len(), 32);
    }
}
