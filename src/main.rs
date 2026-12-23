// Local administrative registry. This process has no packet forwarding privileges.
mod auth;
mod devices;

use std::{net::SocketAddr, process::ExitCode, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, FromRef, Request},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use sqlx::PgPool;
use tower_http::services::{ServeDir, ServeFile};

type Failure = (StatusCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;

#[allow(clippy::needless_pass_by_value)] // Takes ownership so it can be passed to map_err directly.
fn storage(error: sqlx::Error) -> Failure {
    if let Some(db) = error.as_database_error()
        && db.is_unique_violation()
    {
        let message = match db.constraint() {
            Some("devices_name_key") => "This name is already registered.",
            Some("devices_public_key_key") => "This public key is already registered.",
            Some("users_username_key") => "This username is already taken.",
            _ => {
                eprintln!("Unexpected unique violation: {error}");
                "A conflicting record already exists. Refresh and try again."
            }
        };
        return (StatusCode::CONFLICT, message);
    }
    eprintln!("Database operation failed: {error}");
    (StatusCode::SERVICE_UNAVAILABLE, "Database unavailable.")
}

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    limiter: auth::Limiter,
}
impl FromRef<AppState> for PgPool {
    fn from_ref(state: &AppState) -> PgPool {
        state.pool.clone()
    }
}

async fn no_store(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
async fn secure_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
fn app(state: AppState) -> Router {
    let admin = Router::new()
        .route("/devices", get(devices::list).post(devices::register))
        .route("/devices/{id}/decisions", post(devices::decide))
        .route("/devices/{id}/enrollment-key", post(devices::reissue_key))
        .route("/audit", get(devices::audit))
        .route("/users", get(auth::list_users).post(auth::create_user))
        .route("/users/{id}", post(auth::update_user))
        .route_layer(middleware::from_fn(auth::require_admin));
    let signed_in = Router::new()
        .route("/logout", post(auth::logout))
        .route("/me", get(auth::me))
        .route("/me/devices", get(devices::mine))
        .merge(admin)
        .route_layer(middleware::from_fn_with_state(
            state.pool.clone(),
            auth::require_session,
        ));
    let api = Router::new()
        .route("/login", post(auth::login))
        .route("/enroll", post(devices::enroll))
        .merge(signed_in)
        // Keep unknown API paths out of the UI's index.html fallback.
        .fallback(|| async { (StatusCode::NOT_FOUND, "Not found.") })
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn(no_store))
        .with_state(state);
    Router::new()
        .nest("/api", api)
        .route("/healthz", get(|| async { "ok" }))
        .fallback_service(ServeDir::new("ui/dist").fallback(ServeFile::new("ui/dist/index.html")))
        .layer(middleware::from_fn(secure_headers))
}
fn bind_address() -> String {
    std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into())
}
async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Install Ctrl+C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {},
        () = terminate => {},
    }
    println!("Shutdown requested. Finishing in-flight requests.");
}
/// Container health probe. The runtime image has no curl, so the binary checks itself.
async fn healthcheck() -> ExitCode {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut addr) = bind_address().parse::<SocketAddr>() else {
        eprintln!("BIND must be an IP address and port for the health check");
        return ExitCode::FAILURE;
    };
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.ok()?;
        Some(reply.starts_with(b"HTTP/1.1 200"))
    };
    match tokio::time::timeout(Duration::from_secs(3), probe).await {
        Ok(Some(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck().await;
    }
    if std::env::var_os("LAB_ADMIN_TOKEN").is_some() {
        println!("LAB_ADMIN_TOKEN is no longer used. Sign in with a username and password.");
    }
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .await
        .expect("Connect to PostgreSQL");
    sqlx::migrate!().run(&pool).await.expect("Run migrations");
    auth::bootstrap(&pool).await;
    let addr = bind_address();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("Bind HTTP listener");
    println!("Registry listening on {addr}");
    let state = AppState {
        pool: pool.clone(),
        limiter: auth::Limiter::default(),
    };
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Serve HTTP");
    pool.close().await;
    println!("Registry stopped.");
    ExitCode::SUCCESS
}

/// Handler tests against a real database. Each test gets a fresh database from
/// `sqlx::test`. Run with `DATABASE_URL` pointing at a role that can create
/// databases: `cargo test -- --include-ignored`.
#[cfg(test)]
mod api_tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request as HttpRequest;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    const PASSWORD: &str = "correct horse battery";

    struct Lab {
        router: Router,
        pool: PgPool,
    }
    impl Lab {
        async fn new(pool: PgPool) -> Self {
            auth::insert_user(&pool, "admin", PASSWORD, "admin")
                .await
                .unwrap();
            let router = app(AppState {
                pool: pool.clone(),
                limiter: auth::Limiter::default(),
            });
            Lab { router, pool }
        }
        async fn call(
            &self,
            method: &str,
            path: &str,
            body: Option<Value>,
            token: Option<&str>,
        ) -> (StatusCode, axum::http::HeaderMap, String) {
            let mut req = HttpRequest::builder().method(method).uri(path);
            if let Some(token) = token {
                req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let req = match body {
                Some(b) => req
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(b.to_string())),
                None => req.body(Body::empty()),
            }
            .unwrap();
            let response = self.router.clone().oneshot(req).await.unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (
                status,
                headers,
                String::from_utf8_lossy(&bytes).into_owned(),
            )
        }
        async fn json(
            &self,
            method: &str,
            path: &str,
            body: Option<Value>,
            token: Option<&str>,
        ) -> (StatusCode, Value) {
            let (status, _, text) = self.call(method, path, body, token).await;
            (
                status,
                serde_json::from_str(&text).unwrap_or(Value::String(text)),
            )
        }
        async fn login(&self, username: &str, password: &str) -> String {
            let body = json!({"username": username, "password": password});
            let (status, value) = self.json("POST", "/api/login", Some(body), None).await;
            assert_eq!(status, StatusCode::OK, "{value}");
            value["token"].as_str().unwrap().to_owned()
        }
    }
    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn sessions_roles_and_unknown_paths(pool: PgPool) {
        let lab = Lab::new(pool).await;
        assert_eq!(
            lab.call("GET", "/api/devices", None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            lab.call("GET", "/api/devices", None, Some("bogus")).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            lab.call("GET", "/api/nope", None, None).await.0,
            StatusCode::NOT_FOUND
        );
        let wrong = json!({"username": "admin", "password": "wrong password!"});
        assert_eq!(
            lab.call("POST", "/api/login", Some(wrong), None).await.0,
            StatusCode::UNAUTHORIZED
        );

        let admin = lab.login("admin", PASSWORD).await;
        let (status, me) = lab.json("GET", "/api/me", None, Some(&admin)).await;
        assert_eq!(
            (status, me["role"].as_str()),
            (StatusCode::OK, Some("admin"))
        );

        let new_user = json!({"username": "member", "password": PASSWORD, "role": "user"});
        assert_eq!(
            lab.call("POST", "/api/users", Some(new_user), Some(&admin))
                .await
                .0,
            StatusCode::CREATED
        );
        let member = lab.login("member", PASSWORD).await;
        assert_eq!(
            lab.call("GET", "/api/devices", None, Some(&member)).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            lab.call("GET", "/api/me/devices", None, Some(&member))
                .await
                .0,
            StatusCode::OK
        );

        assert_eq!(
            lab.call("POST", "/api/logout", None, Some(&admin)).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            lab.call("GET", "/api/me", None, Some(&admin)).await.0,
            StatusCode::UNAUTHORIZED
        );

        let (status, headers, _) = lab.call("GET", "/healthz", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn repeated_failures_are_throttled(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let wrong = json!({"username": "admin", "password": "wrong password!"});
        for _ in 0..5 {
            assert_eq!(
                lab.call("POST", "/api/login", Some(wrong.clone()), None)
                    .await
                    .0,
                StatusCode::UNAUTHORIZED
            );
        }
        let right = json!({"username": "admin", "password": PASSWORD});
        assert_eq!(
            lab.call("POST", "/api/login", Some(right), None).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn disabling_an_account_ends_its_sessions(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let new_user = json!({"username": "member", "password": PASSWORD, "role": "user"});
        let (_, user) = lab
            .json("POST", "/api/users", Some(new_user), Some(&admin))
            .await;
        let member = lab.login("member", PASSWORD).await;
        let path = format!("/api/users/{}", user["id"].as_str().unwrap());
        assert_eq!(
            lab.call("POST", &path, Some(json!({"disabled": true})), Some(&admin))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            lab.call("GET", "/api/me", None, Some(&member)).await.0,
            StatusCode::UNAUTHORIZED
        );
        let retry = json!({"username": "member", "password": PASSWORD});
        assert_eq!(
            lab.call("POST", "/api/login", Some(retry), None).await.0,
            StatusCode::UNAUTHORIZED
        );

        let (_, users) = lab.json("GET", "/api/users", None, Some(&admin)).await;
        let admin_id = users
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == "admin")
            .unwrap()["id"]
            .clone();
        let own = format!("/api/users/{}", admin_id.as_str().unwrap());
        assert_eq!(
            lab.call("POST", &own, Some(json!({"disabled": true})), Some(&admin))
                .await
                .0,
            StatusCode::CONFLICT
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn registration_trims_and_reports_conflicts(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let body = json!({"name": " Lab-1 ", "public_key": format!("{}\n", key(7))});
        let (status, device) = lab
            .json("POST", "/api/devices", Some(body), Some(&admin))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{device}");
        assert_eq!(device["name"], "lab-1");
        assert_eq!(device["public_key"], key(7));
        assert_eq!(device["state"], "pending");
        assert!(device.get("enrollment_key").is_none());

        let dup_name = json!({"name": "lab-1", "public_key": key(8)});
        let (status, _, text) = lab
            .call("POST", "/api/devices", Some(dup_name), Some(&admin))
            .await;
        assert_eq!(
            (status, text.as_str()),
            (StatusCode::CONFLICT, "This name is already registered.")
        );
        let dup_key = json!({"name": "lab-2", "public_key": key(7)});
        let (status, _, text) = lab
            .call("POST", "/api/devices", Some(dup_key), Some(&admin))
            .await;
        assert_eq!(
            (status, text.as_str()),
            (
                StatusCode::CONFLICT,
                "This public key is already registered."
            )
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn decisions_check_revision_and_record_audit(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let body = json!({"name": "lab-3", "public_key": key(9)});
        let (_, device) = lab
            .json("POST", "/api/devices", Some(body), Some(&admin))
            .await;
        let path = format!("/api/devices/{}/decisions", device["id"].as_str().unwrap());
        let decide = |revision: i32, state: &str| {
            Some(json!({"revision": revision, "state": state, "reason": "test"}))
        };
        let t = Some(admin.as_str());

        assert_eq!(
            lab.call("POST", &path, decide(1, "quarantined"), t).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            lab.call("POST", &path, decide(1, "approved"), t).await.0,
            StatusCode::OK
        );
        assert_eq!(
            lab.call("POST", &path, decide(1, "revoked"), t).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            lab.call("POST", &path, decide(2, "revoked"), t).await.0,
            StatusCode::OK
        );
        assert_eq!(
            lab.call("POST", &path, decide(3, "approved"), t).await.0,
            StatusCode::CONFLICT
        );

        let (_, events) = lab.json("GET", "/api/audit", None, t).await;
        let events = events.as_array().unwrap();
        let revisions: Vec<i64> = events
            .iter()
            .map(|e| e["revision"].as_i64().unwrap())
            .collect();
        assert_eq!(revisions, [3, 2, 1]);
        assert!(events.iter().all(|e| e["actor"] == "admin"));
        let outbox: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
        assert_eq!(outbox, 3);
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn enrollment_keys_are_single_use(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let t = Some(admin.as_str());
        let (status, issued) = lab
            .json("POST", "/api/devices", Some(json!({"name": "node-1"})), t)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{issued}");
        assert_eq!(
            (issued["state"].as_str(), issued["public_key"].is_null()),
            (Some("enrolling"), true)
        );
        let first_key = issued["enrollment_key"].as_str().unwrap().to_owned();
        let id = issued["id"].as_str().unwrap().to_owned();

        // Reissuing replaces the first key.
        let (status, reissued) = lab
            .json(
                "POST",
                &format!("/api/devices/{id}/enrollment-key"),
                None,
                t,
            )
            .await;
        assert_eq!(
            (status, reissued["revision"].as_i64()),
            (StatusCode::OK, Some(2))
        );
        let second_key = reissued["enrollment_key"].as_str().unwrap().to_owned();
        let with = |k: &str, b: u8| Some(json!({"enrollment_key": k, "public_key": key(b)}));
        assert_eq!(
            lab.call("POST", "/api/enroll", with(&first_key, 1), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        let (status, device) = lab
            .json("POST", "/api/enroll", with(&second_key, 2), None)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{device}");
        assert_eq!(
            (device["state"].as_str(), device["revision"].as_i64()),
            (Some("pending"), Some(3))
        );
        assert_eq!(device["public_key"], key(2));
        assert_eq!(
            lab.call("POST", "/api/enroll", with(&second_key, 3), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            lab.call(
                "POST",
                &format!("/api/devices/{id}/enrollment-key"),
                None,
                t
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        // Revoking an enrolling device invalidates its key.
        let (_, other) = lab
            .json("POST", "/api/devices", Some(json!({"name": "node-2"})), t)
            .await;
        let path = format!("/api/devices/{}/decisions", other["id"].as_str().unwrap());
        let revoke = json!({"revision": 1, "state": "revoked", "reason": "cancelled"});
        assert_eq!(
            lab.call("POST", &path, Some(revoke), t).await.0,
            StatusCode::OK
        );
        let other_key = other["enrollment_key"].as_str().unwrap();
        assert_eq!(
            lab.call("POST", "/api/enroll", with(other_key, 4), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn signed_in_users_enroll_their_own_devices(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let new_user = json!({"username": "member", "password": PASSWORD, "role": "user"});
        lab.call("POST", "/api/users", Some(new_user), Some(&admin))
            .await;
        let member = lab.login("member", PASSWORD).await;

        let anonymous = json!({"name": "laptop", "public_key": key(5)});
        assert_eq!(
            lab.call("POST", "/api/enroll", Some(anonymous), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let body = json!({"name": "Laptop", "public_key": key(5)});
        let (status, device) = lab
            .json("POST", "/api/enroll", Some(body), Some(&member))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{device}");
        assert_eq!(
            (device["state"].as_str(), device["owner"].as_str()),
            (Some("pending"), Some("member"))
        );

        let (_, mine) = lab
            .json("GET", "/api/me/devices", None, Some(&member))
            .await;
        assert_eq!(mine.as_array().unwrap().len(), 1);
        let (_, all) = lab.json("GET", "/api/devices", None, Some(&admin)).await;
        assert_eq!(all[0]["owner"], "member");
        let (_, events) = lab.json("GET", "/api/audit", None, Some(&admin)).await;
        assert_eq!(events[0]["actor"], "member");
    }
}
