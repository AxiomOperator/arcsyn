//! User accounts, password sign-in and server-side sessions. The admin UI and the
//! agent share this flow: POST /api/login returns a bearer session token.
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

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

use crate::{AppState, Failure, Result, storage};

pub const SESSION_HOURS: i32 = 12;
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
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

/// Per-username failed sign-in counter. In memory: resets on restart.
#[derive(Clone, Default)]
pub struct Limiter(Arc<Mutex<HashMap<String, (u32, Instant)>>>);
impl Limiter {
    fn blocked(&self, user: &str) -> bool {
        let map = self.0.lock().expect("limiter lock");
        map.get(user)
            .is_some_and(|(n, t)| *n >= MAX_FAILURES && t.elapsed() < FAILURE_WINDOW)
    }
    fn failed(&self, user: &str) {
        let mut map = self.0.lock().expect("limiter lock");
        if map.len() > 10_000 {
            map.retain(|_, (_, t)| t.elapsed() < FAILURE_WINDOW);
        }
        let entry = map.entry(user.to_owned()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }
    fn succeeded(&self, user: &str) {
        self.0.lock().expect("limiter lock").remove(user);
    }
}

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
    State(state): State<AppState>,
    Json(input): Json<Credentials>,
) -> Result<Json<Value>> {
    let username = input.username.trim().to_ascii_lowercase();
    if state.limiter.blocked(&username) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Wait 15 minutes and try again.",
        ));
    }
    let row: Option<(Uuid, String, String, bool)> =
        sqlx::query_as("SELECT id,password_hash,role,disabled FROM users WHERE username=$1")
            .bind(&username)
            .fetch_optional(&state.pool)
            .await
            .map_err(storage)?;
    let account = if let Some((id, hash, role, disabled)) = row {
        (verify_password(input.password, hash).await && !disabled).then_some((id, role))
    } else {
        verify_password(input.password, DUMMY_HASH.clone()).await;
        None
    };
    let Some((id, role)) = account else {
        state.limiter.failed(&username);
        eprintln!("Failed sign-in for {username:?}");
        return Err((StatusCode::UNAUTHORIZED, "Incorrect username or password."));
    };
    state.limiter.succeeded(&username);
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&state.pool)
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
    .fetch_one(&state.pool)
    .await
    .map_err(storage)?;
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
    sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
        .bind(&actor.token_hash)
        .execute(&pool)
        .await
        .map_err(storage)?;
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
/// Insert an account. Shared by the API, startup bootstrap and tests.
pub async fn insert_user(
    pool: &PgPool,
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
    .fetch_one(pool)
    .await
    .map_err(storage)
}
pub async fn create_user(
    Extension(actor): Extension<Actor>,
    State(pool): State<PgPool>,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<Value>)> {
    let username = input.username.trim().to_ascii_lowercase();
    let user = insert_user(&pool, &username, &input.password, &input.role).await?;
    eprintln!(
        "{:?} created {} account {username:?}",
        actor.username, input.role
    );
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
    tx.commit().await.map_err(storage)?;
    eprintln!(
        "{:?} updated account {} (disabled: {:?}, password reset: {})",
        actor.username,
        user["username"],
        change.disabled,
        hash.is_some()
    );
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
    match insert_user(pool, &username, &password, "admin").await {
        Ok(_) => println!("Created administrator account {username:?}."),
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
    fn limiter_blocks_after_repeated_failures() {
        let limiter = Limiter::default();
        for _ in 0..MAX_FAILURES {
            assert!(!limiter.blocked("someone"));
            limiter.failed("someone");
        }
        assert!(limiter.blocked("someone"));
        assert!(!limiter.blocked("someone-else"));
        limiter.succeeded("someone");
        assert!(!limiter.blocked("someone"));
    }
    #[test]
    fn tokens_are_distinct_and_hashed() {
        let (a, b) = (random_token(), random_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(digest(&a).len(), 32);
    }
}
