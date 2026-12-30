//! End-to-end integration tests.
//!
//! These tests need a PostgreSQL server and **fail loudly** when none is configured:
//! set `TEST_DATABASE_URL` (preferred) or `DATABASE_URL` to a connection string whose
//! role has the `CREATEDB` privilege (or is a superuser). Every test creates and
//! drops its own isolated `messenger_test_<uuid>` database, even when it panics.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;

use messenger_server::models::{Conversation, Message, ServerWsMessage};
use messenger_server::routes::{
    AppState, AuthResponse, ConversationsListResponse, MessagesListResponse, build_router,
};
use messenger_server::storage::custom_db::CustomDbStore;
use messenger_server::storage::mirrored::MirroredStore;
use messenger_server::storage::postgres::PostgresStore;
use messenger_server::storage::{AuditReport, DiscrepancyKind, ValidationStats};


#[path = "../common/mod.rs"]
mod common;

use common::{
    DbGuard, base_database_url, create_isolated_pg_db, derive_db_urls, generate_test_tls_certs,
};

mod attachments;
mod auth_sessions;
mod groups;
mod messaging;
mod storage_parity;

const ADMIN_TOKEN: &str = "integration-admin-token-0123456789";
const TEST_PASSWORD: &str = "integration-test-password-123";
const NO_FRAME_WINDOW: Duration = Duration::from_millis(400);

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct TestServer {
    base_url: String,
    ws_url: String,
    client: reqwest::Client,
    store: MirroredStore,
    admin_token: Option<String>,
    db_url: String,
    custom_db_path: PathBuf,
    server_task: JoinHandle<()>,
    _tempdir: TempDir,
    // Declared last so it is dropped last (after the server is aborted).
    _db_guard: DbGuard,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

fn spawn_app(
    listener: TcpListener,
    store: MirroredStore,
    admin_token: Option<String>,
) -> JoinHandle<()> {
    let app = build_router(AppState::with_admin_token(store, admin_token));
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    })
}

impl TestServer {
    async fn start() -> Self {
        Self::start_with_admin_token(Some(ADMIN_TOKEN)).await
    }

    async fn start_with_admin_token(admin_token: Option<&str>) -> Self {
        Self::start_with_state(admin_token, |s| s).await
    }

    async fn start_with_state(
        admin_token: Option<&str>,
        configure: impl FnOnce(AppState) -> AppState,
    ) -> Self {
        let isolated = create_isolated_pg_db().await;
        let db_guard = isolated.guard;
        let test_db_url = isolated.db_url;

        let tempdir = tempfile::tempdir().expect("tempdir for custom db");
        let custom_db_path = tempdir.path().join("custom_test.db");

        let store = open_store(&test_db_url, &custom_db_path).await;
        store.migrate().await.expect("run migrations");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("local addr");
        let admin_token = admin_token.map(str::to_string);
        let state = configure(AppState::with_admin_token(
            store.clone(),
            admin_token.clone(),
        ));
        let app = build_router(state);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        Self {
            base_url: format!("http://{addr}"),
            ws_url: format!("ws://{addr}/ws"),
            client: reqwest::Client::new(),
            store,
            admin_token,
            db_url: test_db_url,
            custom_db_path,
            server_task,
            _tempdir: tempdir,
            _db_guard: db_guard,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn register(&self, username: &str) -> AuthResponse {
        self.register_with_password(username, TEST_PASSWORD).await
    }

    async fn register_with_password(&self, username: &str, password: &str) -> AuthResponse {
        let resp = self
            .client
            .post(self.url("/api/v1/users/register"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("register request");
        assert_eq!(resp.status(), StatusCode::CREATED, "register {username}");
        resp.json().await.expect("register json")
    }

    async fn login(&self, username: &str) -> AuthResponse {
        self.login_with_password(username, TEST_PASSWORD).await
    }

    async fn login_with_password(&self, username: &str, password: &str) -> AuthResponse {
        let resp = self
            .client
            .post(self.url("/api/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("login request");
        assert_eq!(resp.status(), StatusCode::OK, "login {username}");
        resp.json().await.expect("login json")
    }

    /// Sends a message over HTTP and asserts `201 Created`.
    async fn send_message(&self, token: &str, body: Value) -> Message {
        let resp = self
            .client
            .post(self.url("/api/v1/messages"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("send message request");
        assert_eq!(resp.status(), StatusCode::CREATED, "send {body}");
        resp.json().await.expect("message json")
    }

    async fn direct_conversation(&self, token: &str, peer_username: &str) -> Conversation {
        let resp = self
            .client
            .post(self.url("/api/v1/conversations/direct"))
            .bearer_auth(token)
            .json(&json!({ "peer_username": peer_username }))
            .send()
            .await
            .expect("direct conversation request");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "direct conv with {peer_username}"
        );
        resp.json().await.expect("conversation json")
    }

    async fn history(&self, token: &str, conv_id: Uuid, query: &str) -> reqwest::Response {
        self.client
            .get(self.url(&format!("/api/v1/conversations/{conv_id}/messages{query}")))
            .bearer_auth(token)
            .send()
            .await
            .expect("history request")
    }

    async fn history_ok(&self, token: &str, conv_id: Uuid, query: &str) -> MessagesListResponse {
        let resp = self.history(token, conv_id, query).await;
        assert_eq!(resp.status(), StatusCode::OK, "history {query}");
        resp.json().await.expect("history json")
    }

    fn admin_token(&self) -> &str {
        self.admin_token.as_deref().expect("admin token configured")
    }

    async fn stats_text(&self) -> String {
        let resp = self
            .client
            .get(self.url("/api/v1/storage/validation"))
            .bearer_auth(self.admin_token())
            .send()
            .await
            .expect("validation request");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.text().await.expect("validation body")
    }

    async fn stats(&self) -> ValidationStats {
        serde_json::from_str(&self.stats_text().await).expect("ValidationStats json")
    }

    async fn audit_text(&self) -> String {
        let resp = self
            .client
            .post(self.url("/api/v1/storage/audit"))
            .bearer_auth(self.admin_token())
            .send()
            .await
            .expect("audit request");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.text().await.expect("audit body")
    }

    async fn audit(&self) -> AuditReport {
        serde_json::from_str(&self.audit_text().await).expect("AuditReport json")
    }

    async fn connect_ws(&self, token: &str) -> WsStream {
        let req = ws_bearer_request(&self.ws_url, token);
        let (mut ws, _) = connect_async(req).await.expect("ws connect");
        assert!(
            matches!(
                next_ws_frame(&mut ws).await,
                ServerWsMessage::Connected { .. }
            ),
            "first WS frame must be Connected"
        );
        ws
    }
}

fn ws_bearer_request(
    ws_url: &str,
    token: &str,
) -> tokio_tungstenite::tungstenite::http::Request<()> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = ws_url.into_client_request().expect("valid ws url");
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {token}")
            .parse()
            .expect("valid auth header"),
    );
    req
}

async fn open_store(db_url: &str, custom_db_path: &std::path::Path) -> MirroredStore {
    // Small pools: every test owns a database, and tests run in parallel against a
    // Postgres server whose `max_connections` defaults to 100.
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(db_url)
        .await
        .expect("connect to isolated test db");
    let custom = CustomDbStore::open(custom_db_path).expect("open custom db");
    MirroredStore::new(PostgresStore::new(pool), custom, 100)
}

/// Reads the next *text* frame as a `ServerWsMessage` (skipping control frames).
async fn next_ws_frame(stream: &mut WsStream) -> ServerWsMessage {
    loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("timed out waiting for WS frame")
            .expect("WS stream ended")
            .expect("WS read error");
        match raw {
            WsMsg::Text(text) => {
                return serde_json::from_str(&text).expect("valid ServerWsMessage JSON");
            }
            WsMsg::Ping(_) | WsMsg::Pong(_) => continue,
            other => panic!("expected text WS frame, got {other:?}"),
        }
    }
}

/// Collects every text frame that arrives within `window`.
async fn drain_ws_frames(stream: &mut WsStream, window: Duration) -> Vec<ServerWsMessage> {
    let mut frames = Vec::new();
    let deadline = tokio::time::Instant::now() + window;
    while let Ok(Some(Ok(raw))) = tokio::time::timeout_at(deadline, stream.next()).await {
        if let WsMsg::Text(text) = raw {
            frames.push(serde_json::from_str(&text).expect("valid ServerWsMessage JSON"));
        }
    }
    frames
}

async fn assert_no_ws_frame(stream: &mut WsStream, who: &str) {
    let frames = drain_ws_frames(stream, NO_FRAME_WINDOW).await;
    assert!(
        frames.is_empty(),
        "{who} must not receive frames, got {frames:?}"
    );
}

async fn ws_send(stream: &mut WsStream, frame: Value) {
    stream
        .send(WsMsg::Text(frame.to_string().into()))
        .await
        .expect("ws send");
}

/// Waits until the server closes the socket (Close frame, stream end, or error).
async fn expect_ws_closed(stream: &mut WsStream) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("timed out waiting for server to close the websocket")
        {
            None | Some(Err(_)) | Some(Ok(WsMsg::Close(_))) => return,
            Some(Ok(_)) => continue,
        }
    }
}

/// Polls `/health` until exactly `expected` users are online (socket teardown is async).
async fn wait_until_offline(server: &TestServer, expected: u64) {
    for _ in 0..100 {
        let health: Value = server
            .client
            .get(server.url("/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if health["online_users"] == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("online_users never reached {expected}");
}

/// Asserts the status and the documented `{"error":{"code","message"}}` schema.
async fn assert_error(resp: reqwest::Response, status: StatusCode, code: &str) {
    assert_eq!(resp.status(), status);
    let body: Value = resp.json().await.expect("error json");
    assert_eq!(body["error"]["code"], code, "error body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "error message must be a non-empty string: {body}"
    );
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(1),
        "error body must only contain `error`: {body}"
    );
}

// ---------------------------------------------------------------------------
// Core flows
// ---------------------------------------------------------------------------


fn parse_session_cookie_value(headers: &reqwest::header::HeaderMap) -> Option<String> {
    use messenger_server::routes::SESSION_COOKIE_NAME;
    for val in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        let first = raw.split(';').next().unwrap_or("").trim();
        if let Some((name, token)) = first.split_once('=')
            && name.trim() == SESSION_COOKIE_NAME
        {
            return Some(token.trim().to_string());
        }
    }
    None
}

fn find_session_set_cookie_header(headers: &reqwest::header::HeaderMap) -> Option<String> {
    use messenger_server::routes::SESSION_COOKIE_NAME;
    let prefix = format!("{SESSION_COOKIE_NAME}=");
    headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with(&prefix))
        .map(str::to_string)
}

async fn mint_ws_ticket(server: &TestServer, token: &str) -> String {
    let resp = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .bearer_auth(token)
        .send()
        .await
        .expect("ws-ticket request");
    assert_eq!(resp.status(), StatusCode::OK, "mint ws-ticket");
    let body: Value = resp.json().await.expect("ws-ticket json");
    body["ticket"].as_str().expect("ticket string").to_string()
}

async fn assert_ws_ticket_rejected_401(server: &TestServer, ticket: &str) {
    let err = connect_async(format!("{}?ticket={ticket}", server.ws_url))
        .await
        .expect_err("revoked/expired ws ticket must be rejected");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 for rejected ws ticket, got {other:?}"),
    }
}

async fn assert_ws_alive(ws: &mut WsStream) {
    ws_send(ws, json!({ "type": "ping" })).await;
    assert!(
        matches!(next_ws_frame(ws).await, ServerWsMessage::Pong),
        "expected Pong on alive websocket"
    );
}

