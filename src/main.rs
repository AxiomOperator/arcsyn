// Local administrative registry. This process has no packet forwarding privileges.
mod access;
mod auth;
mod devices;
mod events;
mod network;

use std::{net::SocketAddr, process::ExitCode, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, FromRef, Request},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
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
            Some("device_groups_name_key") => "A group with this name already exists.",
            Some("access_rules_unique") => "This rule already exists.",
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
    network: network::Network,
}
impl FromRef<AppState> for PgPool {
    fn from_ref(state: &AppState) -> PgPool {
        state.pool.clone()
    }
}
impl FromRef<AppState> for network::Network {
    fn from_ref(state: &AppState) -> network::Network {
        state.network.clone()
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
        // style-src allows exactly one inline style attribute, by hash: the
        // `display:block;overflow:visible` that TanStack Charts writes on each chart's
        // <svg>. Any other inline style is still refused; tests/browser.py fails on
        // a CSP violation, so a library change to that markup is caught.
        HeaderValue::from_static(concat!(
            "default-src 'self'; ",
            "style-src 'self' 'unsafe-hashes' 'sha256-o/Uyw7zLo4J8BUBBgP512YM+8EomgU1+Z2HO2gZtb3E='; ",
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )),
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
        .route(
            "/groups",
            get(access::list_groups).post(access::create_group),
        )
        .route("/groups/{id}", delete(access::delete_group))
        .route("/groups/{id}/members", post(access::add_member))
        .route(
            "/groups/{id}/members/{device}",
            delete(access::remove_member),
        )
        .route("/rules", get(access::list_rules).post(access::create_rule))
        .route("/rules/{id}", delete(access::delete_rule))
        .route("/audit", get(events::audit))
        .route("/stats", get(events::stats))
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
        // Authenticated with the device credential, never a user session.
        .route("/agent/sync", post(network::sync))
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
    let network = network::Network::from_env(&pool).await;
    let addr = bind_address();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("Bind HTTP listener");
    println!("Registry listening on {addr}");
    let state = AppState {
        pool: pool.clone(),
        network,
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
            Self::with_prefix(pool, "100.96.0.0/16", 16).await
        }
        async fn with_prefix(pool: PgPool, prefix: &str, prefix_len: i32) -> Self {
            auth::insert_user(&pool, "admin", PASSWORD, "admin")
                .await
                .unwrap();
            let router = app(AppState {
                pool: pool.clone(),
                network: network::Network {
                    prefix: prefix.into(),
                    prefix_len,
                    refresh_seconds: 30,
                    ttl_seconds: 300,
                },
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
            lab.call("POST", "/api/login", Some(right.clone()), None)
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        // The block is stored in the database, so a restarted server keeps it.
        let restarted = Lab {
            router: app(AppState {
                pool: lab.pool.clone(),
                network: network::Network {
                    prefix: "100.96.0.0/16".into(),
                    prefix_len: 16,
                    refresh_seconds: 30,
                    ttl_seconds: 300,
                },
            }),
            pool: lab.pool.clone(),
        };
        assert_eq!(
            restarted
                .call("POST", "/api/login", Some(right), None)
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Five failures and the lockout are in the audit log.
        let locked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM admin_events WHERE action='sign_in.locked' AND subject='admin'",
        )
        .fetch_one(&lab.pool)
        .await
        .unwrap();
        assert_eq!(locked, 1);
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
        let events: Vec<&Value> = events
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "device")
            .collect();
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

    /// Create a device with a manual key and approve it. Returns its id.
    async fn approved_device(lab: &Lab, admin: &str, name: &str, byte: u8) -> (StatusCode, String) {
        let body = json!({"name": name, "public_key": key(byte)});
        let (_, device) = lab
            .json("POST", "/api/devices", Some(body), Some(admin))
            .await;
        let id = device["id"].as_str().unwrap().to_owned();
        let approve = json!({"revision": 1, "state": "approved", "reason": "test"});
        let path = format!("/api/devices/{id}/decisions");
        (
            lab.call("POST", &path, Some(approve), Some(admin)).await.0,
            id,
        )
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn approval_allocates_addresses_until_the_prefix_is_full(pool: PgPool) {
        let lab = Lab::with_prefix(pool, "10.9.0.0/30", 30).await;
        let admin = lab.login("admin", PASSWORD).await;
        let (status, first) = approved_device(&lab, &admin, "one", 1).await;
        assert_eq!(status, StatusCode::OK);
        let (_, second) = approved_device(&lab, &admin, "two", 2).await;
        let (status, _) = approved_device(&lab, &admin, "three", 3).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (_, devices) = lab.json("GET", "/api/devices", None, Some(&admin)).await;
        let address = |id: &str| {
            devices
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["id"] == id)
                .unwrap()["address"]
                .clone()
        };
        assert_eq!(address(&first), "10.9.0.1");
        assert_eq!(address(&second), "10.9.0.2");

        // Quarantine and reapproval keep the address.
        let path = format!("/api/devices/{first}/decisions");
        let quarantine = json!({"revision": 2, "state": "quarantined", "reason": "test"});
        assert_eq!(
            lab.call("POST", &path, Some(quarantine), Some(&admin))
                .await
                .0,
            StatusCode::OK
        );
        let approve = json!({"revision": 3, "state": "approved", "reason": "test"});
        let (_, device) = lab.json("POST", &path, Some(approve), Some(&admin)).await;
        assert_eq!(device["address"], "10.9.0.1");
    }

    /// Current revision of a device, for decisions after access changes bump it.
    async fn revision(lab: &Lab, admin: &str, id: &str) -> i64 {
        let (_, devices) = lab.json("GET", "/api/devices", None, Some(admin)).await;
        devices
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id)
            .unwrap()["revision"]
            .as_i64()
            .unwrap()
    }
    async fn decide(lab: &Lab, admin: &str, id: &str, state: &str) -> StatusCode {
        let body =
            json!({"revision": revision(lab, admin, id).await, "state": state, "reason": "test"});
        lab.call(
            "POST",
            &format!("/api/devices/{id}/decisions"),
            Some(body),
            Some(admin),
        )
        .await
        .0
    }
    async fn group(lab: &Lab, admin: &str, name: &str, members: &[&str]) -> String {
        let (status, created) = lab
            .json(
                "POST",
                "/api/groups",
                Some(json!({"name": name})),
                Some(admin),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["id"].as_str().unwrap().to_owned();
        for device in members {
            let path = format!("/api/groups/{id}/members");
            let body = json!({"device": device});
            assert_eq!(
                lab.call("POST", &path, Some(body), Some(admin)).await.0,
                StatusCode::CREATED
            );
        }
        id
    }
    async fn rule(
        lab: &Lab,
        admin: &str,
        from: &str,
        to: &str,
        protocol: &str,
        ports: &str,
    ) -> (StatusCode, Value) {
        let body = json!({"source_group": from, "destination_group": to, "protocol": protocol, "ports": ports});
        lab.json("POST", "/api/rules", Some(body), Some(admin))
            .await
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn groups_and_rules(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let t = Some(admin.as_str());
        let (_, a) = approved_device(&lab, &admin, "a", 1).await;
        let (_, b) = approved_device(&lab, &admin, "b", 2).await;

        // Names follow device-name rules and are unique.
        for bad in ["", "Bad Name", "-x"] {
            let body = json!({"name": bad});
            assert_eq!(
                lab.call("POST", "/api/groups", Some(body), t).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let web = group(&lab, &admin, "web", &[&b]).await;
        assert_eq!(
            lab.call("POST", "/api/groups", Some(json!({"name": "WEB"})), t)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let clients = group(&lab, &admin, "clients", &[&a]).await;

        // Membership changes give the device a new revision and history entry.
        assert_eq!(revision(&lab, &admin, &b).await, 3);
        let members = format!("/api/groups/{web}/members");
        assert_eq!(
            lab.call("POST", &members, Some(json!({"device": b})), t)
                .await
                .0,
            StatusCode::CONFLICT
        );

        // Ports are validated, canonicalized and only allowed for TCP and UDP.
        for (protocol, ports) in [("tcp", "0"), ("tcp", "90-80"), ("icmp", "22"), ("sctp", "")] {
            assert_eq!(
                rule(&lab, &admin, &clients, &web, protocol, ports).await.0,
                StatusCode::BAD_REQUEST,
                "{protocol} {ports}"
            );
        }
        let (status, created) = rule(&lab, &admin, &clients, &web, "TCP", "443, 22").await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(
            (
                created["ports"].as_str(),
                created["source"]["name"].as_str()
            ),
            (Some("22,443"), Some("clients"))
        );
        assert_eq!(
            rule(&lab, &admin, &clients, &web, "tcp", "22,443").await.0,
            StatusCode::CONFLICT
        );

        // A group in use cannot be deleted; an unused one can, and its members are told.
        assert_eq!(
            lab.call("DELETE", &format!("/api/groups/{web}"), None, t)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let spare = group(&lab, &admin, "spare", &[&a]).await;
        assert_eq!(
            lab.call("DELETE", &format!("/api/groups/{spare}"), None, t)
                .await
                .0,
            StatusCode::NO_CONTENT
        );

        // Revoked devices cannot join groups.
        assert_eq!(decide(&lab, &admin, &b, "revoked").await, StatusCode::OK);
        assert_eq!(
            lab.call(
                "POST",
                &format!("/api/groups/{clients}/members"),
                Some(json!({"device": b})),
                t
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        // Every change is in the audit log.
        let (_, events) = lab.json("GET", "/api/audit", None, t).await;
        let events = events.as_array().unwrap();
        let admin_actions: Vec<&str> = events
            .iter()
            .filter(|e| e["kind"] == "admin")
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        for action in [
            "group.created",
            "group.deleted",
            "rule.created",
            "sign_in.succeeded",
        ] {
            assert!(
                admin_actions.contains(&action),
                "{action} in {admin_actions:?}"
            );
        }
        let reasons: Vec<&str> = events
            .iter()
            .filter(|e| e["kind"] == "device")
            .map(|e| e["reason"].as_str().unwrap())
            .collect();
        for reason in [
            "Added to group web",
            "Added to group spare",
            "Removed from group spare: group deleted",
        ] {
            assert!(reasons.contains(&reason), "{reason} in {reasons:?}");
        }

        let (_, rules) = lab.json("GET", "/api/rules", None, t).await;
        let id = rules[0]["id"].as_str().unwrap();
        let one = format!("/api/rules/{id}");
        assert_eq!(
            lab.call("DELETE", &one, None, t).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            lab.call("DELETE", &one, None, t).await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn stats_count_todays_activity(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let wrong = json!({"username": "admin", "password": "wrong password!"});
        lab.call("POST", "/api/login", Some(wrong), None).await;
        let admin = lab.login("admin", PASSWORD).await;
        let (_, a) = approved_device(&lab, &admin, "a", 1).await;
        group(&lab, &admin, "web", &[&a]).await;

        let (status, stats) = lab.json("GET", "/api/stats", None, Some(&admin)).await;
        assert_eq!(status, StatusCode::OK, "{stats}");
        assert_eq!(
            (
                stats["days"].as_i64(),
                stats["online_window_seconds"].as_i64()
            ),
            (Some(14), Some(90))
        );
        let activity = stats["activity"].as_array().unwrap();
        assert_eq!(activity.len(), 14);
        assert!(
            activity
                .windows(2)
                .all(|w| w[0]["day"].as_str() < w[1]["day"].as_str())
        );
        let today = &activity[13];
        // Added, approved, then added to a group: three device revisions.
        assert_eq!(
            [
                &today["device_changes"],
                &today["access_changes"],
                &today["account_changes"],
                &today["sign_ins"],
                &today["failed_sign_ins"],
            ],
            [&json!(3), &json!(1), &json!(0), &json!(1), &json!(1)],
            "{today}"
        );
        assert_eq!(
            stats["agents"],
            json!({"online": 0, "stale": 0, "never": 1})
        );
        // Administrators only.
        let new_user = json!({"username": "member", "password": PASSWORD, "role": "user"});
        lab.call("POST", "/api/users", Some(new_user), Some(&admin))
            .await;
        let member = lab.login("member", PASSWORD).await;
        assert_eq!(
            lab.call("GET", "/api/stats", None, Some(&member)).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn account_changes_are_audited(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let t = Some(admin.as_str());
        let new_user = json!({"username": "member", "password": PASSWORD, "role": "user"});
        let (_, user) = lab.json("POST", "/api/users", Some(new_user), t).await;
        let path = format!("/api/users/{}", user["id"].as_str().unwrap());
        lab.call(
            "POST",
            &path,
            Some(json!({"password": "another long password"})),
            t,
        )
        .await;
        let wrong = json!({"username": "member", "password": "wrong password!"});
        lab.call("POST", "/api/login", Some(wrong), None).await;
        lab.call("POST", &path, Some(json!({"disabled": true})), t)
            .await;
        lab.call("POST", "/api/logout", Some(json!({})), t).await;

        let admin = lab.login("admin", PASSWORD).await;
        let (_, events) = lab.json("GET", "/api/audit", None, Some(&admin)).await;
        let seen: Vec<(String, String, String)> = events
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "admin")
            .map(|e| {
                (
                    e["actor"].as_str().unwrap().to_owned(),
                    e["action"].as_str().unwrap().to_owned(),
                    e["subject"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        for expected in [
            ("admin", "user.created", "member"),
            ("admin", "user.password_reset", "member"),
            ("anonymous", "sign_in.failed", "member"),
            ("admin", "user.disabled", "member"),
            ("admin", "session.signed_out", "admin"),
            ("admin", "sign_in.succeeded", "admin"),
        ] {
            let expected = (
                expected.0.to_owned(),
                expected.1.to_owned(),
                expected.2.to_owned(),
            );
            assert!(seen.contains(&expected), "{expected:?} in {seen:?}");
        }
        // Unknown usernames are attacker-chosen text: they are throttled but not logged.
        let ghost = json!({"username": "nobody-here", "password": "wrong password!"});
        lab.call("POST", "/api/login", Some(ghost), None).await;
        let (_, events) = lab.json("GET", "/api/audit", None, Some(&admin)).await;
        assert!(!events.to_string().contains("nobody-here"));
    }

    #[sqlx::test]
    #[ignore = "needs DATABASE_URL"]
    async fn desired_state_follows_approval_and_rules(pool: PgPool) {
        let lab = Lab::new(pool).await;
        let admin = lab.login("admin", PASSWORD).await;
        let t = Some(admin.as_str());
        // Enroll two devices with keys and keep their device credentials.
        let mut enrolled = Vec::new();
        for (name, byte) in [("node-a", 1), ("node-b", 2)] {
            let (_, issued) = lab
                .json("POST", "/api/devices", Some(json!({"name": name})), t)
                .await;
            let body = json!({"enrollment_key": issued["enrollment_key"], "public_key": key(byte)});
            let (status, device) = lab.json("POST", "/api/enroll", Some(body), None).await;
            assert_eq!(status, StatusCode::CREATED, "{device}");
            let token = device["device_token"].as_str().unwrap().to_owned();
            assert!(token.starts_with("asd_"));
            enrolled.push((device["id"].as_str().unwrap().to_owned(), token));
        }
        let [(a, ta), (b, tb)] = <[(String, String); 2]>::try_from(enrolled).unwrap();
        let get = async |token: &str, endpoint: Option<&str>| {
            let body = json!({"endpoint": endpoint, "capabilities": ["firewall"]});
            lab.json("POST", "/api/agent/sync", Some(body), Some(token))
                .await
        };

        // Only device credentials work, and only for enrolled devices.
        assert_eq!(get(&admin, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(get("asd_unknown", None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(
            lab.call("POST", "/api/agent/sync", Some(json!({})), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        // Pending: no interface.
        let (status, state) = get(&ta, None).await;
        assert_eq!(status, StatusCode::OK, "{state}");
        assert_eq!(
            (
                state["device"]["state"].as_str(),
                state["interface"].is_null()
            ),
            (Some("pending"), true)
        );
        assert_eq!(state["refresh_seconds"], 30);
        assert_eq!(state["expires_in_seconds"], 300);

        // Approved without a rule: an address but no peers and nothing accepted.
        for id in [&a, &b] {
            assert_eq!(decide(&lab, &admin, id, "approved").await, StatusCode::OK);
        }
        let (_, alone) = get(&ta, None).await;
        assert_eq!(alone["interface"]["address"], "100.96.0.1/16");
        assert_eq!(alone["peers"], json!([]));
        assert_eq!(alone["firewall"]["inbound"], json!([]));
        assert_eq!(get(&tb, Some("node-b")).await.0, StatusCode::BAD_REQUEST);
        let (_, own) = get(&tb, Some("node-b:51820")).await;
        assert_eq!(own["interface"]["address"], "100.96.0.2/16");

        // clients → web on TCP 8080: both are peers; only the destination accepts.
        let clients = group(&lab, &admin, "clients", &[&a]).await;
        let web = group(&lab, &admin, "web", &[&b]).await;
        assert_eq!(
            rule(&lab, &admin, &clients, &web, "tcp", "8080").await.0,
            StatusCode::CREATED
        );
        let (_, from_a) = get(&ta, Some("node-a:51820")).await;
        assert_eq!(
            from_a["peers"],
            json!([{"name": "node-b", "public_key": key(2), "allowed_ips": ["100.96.0.2/32"], "endpoint": "node-b:51820"}])
        );
        assert_eq!(from_a["firewall"]["inbound"], json!([]));
        assert_ne!(from_a["version"], alone["version"]);
        let (_, from_b) = get(&tb, Some("node-b:51820")).await;
        assert_eq!(from_b["peers"][0]["endpoint"], "node-a:51820");
        assert_eq!(
            from_b["firewall"]["inbound"],
            json!([{"sources": ["100.96.0.1"], "protocol": "tcp", "ports": ["8080"]}])
        );
        assert_eq!(
            get(&ta, Some("node-a:51820")).await.1["version"],
            from_a["version"]
        );

        // An agent that cannot enforce rules gets no peers.
        let (_, old) = lab
            .json(
                "POST",
                "/api/agent/sync",
                Some(json!({"endpoint": "node-b:51820"})),
                Some(&tb),
            )
            .await;
        assert_eq!(
            (old["peers"].clone(), old["notice"].is_string()),
            (json!([]), true)
        );
        assert_eq!(old["firewall"]["inbound"], json!([]));

        // Quarantine removes the device from its peer and takes away its own interface.
        assert_eq!(
            decide(&lab, &admin, &b, "quarantined").await,
            StatusCode::OK
        );
        // The agent reports its endpoint on every sync; omitting it clears the stored value.
        assert_eq!(get(&ta, Some("node-a:51820")).await.1["peers"], json!([]));
        assert!(get(&tb, None).await.1["interface"].is_null());

        // Revoked devices keep their credential only to learn they are revoked.
        assert_eq!(decide(&lab, &admin, &b, "revoked").await, StatusCode::OK);
        let (_, revoked) = get(&tb, None).await;
        assert_eq!(
            (
                revoked["device"]["state"].as_str(),
                revoked["interface"].is_null()
            ),
            (Some("revoked"), true)
        );

        let (_, devices) = lab.json("GET", "/api/devices", None, t).await;
        let node_a = devices
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == a.as_str())
            .unwrap();
        assert_eq!(node_a["endpoint"], "node-a:51820");
        assert!(node_a["last_seen"].is_string());
        assert!(node_a.get("token_hash").is_none());
    }
}
