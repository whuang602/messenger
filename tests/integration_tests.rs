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

const ADMIN_TOKEN: &str = "integration-admin-token-0123456789";
const TEST_PASSWORD: &str = "integration-test-password-123";
const NO_FRAME_WINDOW: Duration = Duration::from_millis(400);

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

fn base_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| {
            panic!(
                "integration tests require PostgreSQL: set TEST_DATABASE_URL (or DATABASE_URL) \
                 to a connection string whose role has CREATEDB, e.g.\n  \
                 DATABASE_URL=\"postgres://messenger:messenger_dev_password@localhost:5432/messenger\" \
                 cargo test --test integration_tests\n\
                 (start Postgres with `docker compose up -d`). Run `cargo test --test \
                 custom_db_tests` for the Postgres-free subset."
            )
        })
}

/// Drops the per-test database when it goes out of scope, including when the test
/// panics, so failed assertions never leak `messenger_test_*` databases.
struct DbGuard {
    admin_url: String,
    db_name: String,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        // Drop cannot be async: run the cleanup on a dedicated thread with its own
        // runtime so it works regardless of the (possibly unwinding) caller runtime.
        let cleanup = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("cleanup runtime");
            rt.block_on(async move {
                match PgPoolOptions::new()
                    .max_connections(1)
                    .connect(&admin_url)
                    .await
                {
                    Ok(pool) => {
                        if let Err(err) = sqlx::query(&format!(
                            r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#
                        ))
                        .execute(&pool)
                        .await
                        {
                            eprintln!("WARNING: failed to drop test database {db_name}: {err}");
                        }
                        pool.close().await;
                    }
                    Err(err) => {
                        eprintln!("WARNING: cannot connect to drop test database {db_name}: {err}")
                    }
                }
            });
        });
        let _ = cleanup.join();
    }
}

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
        let base_db_url = base_database_url();

        // Create an isolated temporary PostgreSQL database for this test.
        let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
        let (admin_url, test_db_url) = derive_db_urls(&base_db_url, &db_name);

        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&admin_url)
            .await
            .unwrap_or_else(|e| panic!("connect to postgres admin db at {admin_url}: {e}"));
        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin_pool)
            .await
            .unwrap_or_else(|e| panic!("create test database (does the role have CREATEDB?): {e}"));
        admin_pool.close().await;
        // From here on the database is always dropped, even if setup or the test panics.
        let db_guard = DbGuard { admin_url, db_name };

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

fn derive_db_urls(base_url: &str, new_db: &str) -> (String, String) {
    let without_query = base_url.split('?').next().unwrap_or(base_url);
    let query = base_url
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();

    let slash = without_query
        .rfind('/')
        .expect("DATABASE_URL must contain /dbname");
    let prefix = &without_query[..slash];
    (
        format!("{prefix}/postgres{query}"),
        format!("{prefix}/{new_db}{query}"),
    )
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

#[tokio::test]
async fn end_to_end_online_1_to_1_websocket_and_full_db_parity() {
    let server = TestServer::start().await;

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let mut alice_ws = server.connect_ws(&alice.token).await;
    let mut bob_ws = server.connect_ws(&bob.token).await;

    // Alice sends a 1-1 message to Bob over WebSocket.
    ws_send(
        &mut alice_ws,
        json!({
            "type": "send_message",
            "client_msg_id": "tmp-1",
            "recipient_id": bob.user.id,
            "body": "Hey Bob, testing 1-1 chat!"
        }),
    )
    .await;

    // Bob receives the message in real time.
    let bob_received = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected Message frame for Bob, got {other:?}"),
    };
    assert_eq!(bob_received.sender_id, alice.user.id);
    assert_eq!(bob_received.recipient_id, Some(bob.user.id));
    assert_eq!(bob_received.seq, 1);
    assert_eq!(bob_received.body, "Hey Bob, testing 1-1 chat!");
    assert_eq!(bob_received.content_type, "text/plain");

    // Alice receives both the Delivered receipt and the MessageAck.
    let frames = [
        next_ws_frame(&mut alice_ws).await,
        next_ws_frame(&mut alice_ws).await,
    ];
    assert!(frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::MessageAck { client_msg_id: Some(cid), message }
            if cid == "tmp-1" && message.id == bob_received.id && message.delivered_at.is_some()
    )));
    assert!(frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::Delivered { message_id, conversation_id, .. }
            if *message_id == bob_received.id && *conversation_id == bob_received.conversation_id
    )));

    // Bob replies using conversation_id and a custom content type.
    ws_send(
        &mut bob_ws,
        json!({
            "type": "send_message",
            "conversation_id": bob_received.conversation_id,
            "content_type": "application/x-e2ee-ciphertext",
            "body": "Got it, Alice!"
        }),
    )
    .await;

    let alice_received = match next_ws_frame(&mut alice_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected reply Message frame for Alice, got {other:?}"),
    };
    assert_eq!(alice_received.sender_id, bob.user.id);
    assert_eq!(alice_received.recipient_id, Some(alice.user.id));
    assert_eq!(alice_received.seq, 2);
    assert_eq!(alice_received.body, "Got it, Alice!");
    assert_eq!(alice_received.content_type, "application/x-e2ee-ciphertext");

    // Wait for Bob's Delivered receipt and MessageAck so mark_message_delivered has committed.
    let bob_frames = [
        next_ws_frame(&mut bob_ws).await,
        next_ws_frame(&mut bob_ws).await,
    ];
    assert!(bob_frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::MessageAck { message, .. }
            if message.id == alice_received.id && message.delivered_at.is_some()
    )));
    assert!(bob_frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::Delivered { message_id, conversation_id, .. }
            if *message_id == alice_received.id && *conversation_id == bob_received.conversation_id
    )));

    // Fetch conversation list & message history via REST.
    let convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(convs.conversations.len(), 1);
    assert_eq!(convs.conversations[0].id, bob_received.conversation_id);
    assert_eq!(convs.conversations[0].last_seq, 2);

    let history = server
        .history_ok(
            &bob.token,
            bob_received.conversation_id,
            "?after_seq=0&limit=50",
        )
        .await;
    assert!(!history.has_more);
    assert_eq!(history.messages.len(), 2);

    let (first, second) = (&history.messages[0], &history.messages[1]);
    assert_eq!((first.seq, second.seq), (1, 2));
    assert_eq!(first.sender_id, alice.user.id);
    assert_eq!(first.recipient_id, Some(bob.user.id));
    assert_eq!(first.body, "Hey Bob, testing 1-1 chat!");
    assert_eq!(first.content_type, "text/plain");
    assert_eq!(second.sender_id, bob.user.id);
    assert_eq!(second.recipient_id, Some(alice.user.id));
    assert_eq!(second.body, "Got it, Alice!");
    assert_eq!(second.content_type, "application/x-e2ee-ciphertext");
    assert!(first.delivered_at.is_some());
    assert!(second.delivered_at.is_some());

    // Validate live parity stats and run the full 1-to-1 DB audit.
    let stats = server.stats().await;
    assert!(stats.writes_attempted > 0);
    assert_eq!(stats.writes_attempted, stats.writes_succeeded);
    assert_eq!(stats.write_errors, 0);
    assert!(stats.reads_checked > 0);
    assert_eq!(stats.reads_checked, stats.reads_matched);
    assert_eq!(stats.read_mismatches, 0);
    assert_eq!(stats.read_errors, 0);
    assert!(stats.recent_discrepancies.is_empty());
    assert!(stats.custom_db_file_bytes.unwrap_or(0) > 0);
    assert!(stats.custom_db_live_bytes > 0);
    assert!(stats.custom_db_live_keys > 0);
    assert_eq!(stats.custom_db_recovered_bytes, 0);

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.users_checked, 2);
    assert_eq!(audit.sessions_checked, 2);
    assert_eq!(audit.conversations_checked, 1);
    assert_eq!(audit.messages_checked, 2);

    let _ = alice_ws.close(None).await;
    let _ = bob_ws.close(None).await;
}

#[tokio::test]
async fn offline_delivery_logout_and_authorization_checks() {
    let server = TestServer::start().await;

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;

    // Duplicate username (case-insensitive) should fail with 409 Conflict.
    let dup = server
        .client
        .post(server.url("/api/v1/users/register"))
        .json(&json!({ "username": "Alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_error(dup, StatusCode::CONFLICT, "conflict").await;

    // Self-DM should fail with 400 Bad Request.
    let self_dm = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "recipient_id": alice.user.id, "body": "talking to myself" }))
        .send()
        .await
        .unwrap();
    assert_error(self_dm, StatusCode::BAD_REQUEST, "bad_request").await;

    // Unknown recipient -> 404.
    let unknown = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "recipient_id": Uuid::new_v4(), "body": "anyone there?" }))
        .send()
        .await
        .unwrap();
    assert_error(unknown, StatusCode::NOT_FOUND, "not_found").await;

    // Alice connects via WS, Bob stays offline.
    let mut alice_ws = server.connect_ws(&alice.token).await;

    // Alice sends 2 messages while Bob is offline (via HTTP REST).
    let m1 = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": "Offline msg 1" }),
        )
        .await;
    assert!(m1.delivered_at.is_none());
    assert_eq!(m1.seq, 1);

    let m2 = server
        .send_message(
            &alice.token,
            json!({ "conversation_id": m1.conversation_id, "body": "Offline msg 2" }),
        )
        .await;
    assert!(m2.delivered_at.is_none());
    assert_eq!(m2.seq, 2);

    // Alice's open WebSocket receives own-message echoes for both HTTP sends (still undelivered).
    let echo1 = next_ws_frame(&mut alice_ws).await;
    let echo2 = next_ws_frame(&mut alice_ws).await;
    assert!(matches!(echo1, ServerWsMessage::Message { message } if message.id == m1.id && message.delivered_at.is_none()));
    assert!(matches!(echo2, ServerWsMessage::Message { message } if message.id == m2.id && message.delivered_at.is_none()));

    // Charlie (non-member) must be forbidden from reading or posting to Alice+Bob's conversation.
    let forbidden_read = server.history(&charlie.token, m1.conversation_id, "").await;
    assert_error(forbidden_read, StatusCode::FORBIDDEN, "forbidden").await;

    let forbidden_send = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&charlie.token)
        .json(&json!({ "conversation_id": m1.conversation_id, "body": "intruder" }))
        .send()
        .await
        .unwrap();
    assert_error(forbidden_send, StatusCode::FORBIDDEN, "forbidden").await;

    // Unknown conversation -> 404; missing auth -> 401.
    let missing_conv = server.history(&alice.token, Uuid::new_v4(), "").await;
    assert_error(missing_conv, StatusCode::NOT_FOUND, "not_found").await;
    let unauth = server
        .client
        .get(server.url("/api/v1/users/me"))
        .send()
        .await
        .unwrap();
    assert_error(unauth, StatusCode::UNAUTHORIZED, "unauthorized").await;

    // Bob now comes online over WebSocket -> should receive both pending messages in order.
    let mut bob_ws = server.connect_ws(&bob.token).await;
    let recv1 = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected offline message 1, got {other:?}"),
    };
    let recv2 = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected offline message 2, got {other:?}"),
    };
    assert_eq!((recv1.id, recv1.seq), (m1.id, 1));
    assert_eq!((recv2.id, recv2.seq), (m2.id, 2));
    assert_eq!(recv1.body, "Offline msg 1");
    assert_eq!(recv2.body, "Offline msg 2");
    assert_eq!(recv1.sender_id, alice.user.id);
    assert_eq!(recv2.sender_id, alice.user.id);
    assert_eq!(recv1.content_type, "text/plain");

    // Alice receives delivery receipts for both messages, in order.
    let d1 = next_ws_frame(&mut alice_ws).await;
    let d2 = next_ws_frame(&mut alice_ws).await;
    assert!(matches!(d1, ServerWsMessage::Delivered { message_id, .. } if message_id == m1.id));
    assert!(matches!(d2, ServerWsMessage::Delivered { message_id, .. } if message_id == m2.id));

    // Delivery is persisted: history shows delivered_at on both and nothing is replayed
    // to a second connection.
    let history = server
        .history_ok(&alice.token, m1.conversation_id, "")
        .await;
    assert_eq!(history.messages.len(), 2);
    assert!(history.messages.iter().all(|m| m.delivered_at.is_some()));
    let mut bob_ws_2 = server.connect_ws(&bob.token).await;
    assert_no_ws_frame(
        &mut bob_ws_2,
        "second Bob tab (no replay of delivered messages)",
    )
    .await;

    // Bob logs out -> exercises session delete in both Postgres and db-engine.
    let logout = server
        .client
        .post(server.url("/api/v1/auth/logout"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let after_logout = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_error(after_logout, StatusCode::UNAUTHORIZED, "unauthorized").await;

    // Full audit confirms 100% parity including deleted session & delivered_at updates.
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.sessions_checked, 2); // alice + charlie (bob logged out)
    assert_eq!(audit.messages_checked, 2);

    let _ = alice_ws.close(None).await;
}

// ---------------------------------------------------------------------------
// Drift detection, admin auth and redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mirrored_validator_detects_custom_db_drift_without_failing_requests() {
    let server = TestServer::start().await;

    let alice = server.register("alice").await;
    let _bob = server.register("bob").await;

    let conv = server.direct_conversation(&alice.token, "bob").await;
    let msg = server
        .send_message(
            &alice.token,
            json!({ "conversation_id": conv.id, "body": "integrity check" }),
        )
        .await;

    // Inject drift directly into db-engine by deleting the message record.
    server
        .store
        .custom_db()
        .debug_delete_raw_key(format!("msg:{}", msg.id))
        .await
        .unwrap();

    // User-facing HTTP read must STILL succeed using PostgreSQL as source of truth.
    let history = server.history_ok(&alice.token, conv.id, "").await;
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].id, msg.id);
    assert_eq!(history.messages[0].body, "integrity check");
    assert_eq!(history.messages[0].sender_id, alice.user.id);
    assert_eq!(history.messages[0].content_type, "text/plain");

    // Live validation telemetry must have recorded a ReadMismatch for list_messages.
    let stats = server.stats().await;
    assert!(stats.read_mismatches >= 1, "stats: {stats:?}");
    assert!(
        stats
            .recent_discrepancies
            .iter()
            .any(|d| { d.kind == DiscrepancyKind::ReadMismatch && d.operation == "list_messages" }),
        "no list_messages ReadMismatch in {:?}",
        stats.recent_discrepancies
    );

    // Full audit must also flag the missing message in the custom DB.
    let audit = server.audit().await;
    assert!(!audit.in_sync);
    assert!(
        audit
            .discrepancies
            .iter()
            .any(|d| d.entity_type == "message" && d.entity_id == msg.id.to_string()),
        "audit did not flag the deleted message: {:?}",
        audit.discrepancies
    );
}

#[tokio::test]
async fn storage_admin_endpoints_require_the_admin_bearer_token() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    for (method, path) in [
        ("GET", "/api/v1/storage/validation"),
        ("POST", "/api/v1/storage/audit"),
    ] {
        let request = |auth: Option<String>| {
            let builder = match method {
                "GET" => server.client.get(server.url(path)),
                _ => server.client.post(server.url(path)),
            };
            match auth {
                Some(value) => builder.header("Authorization", value),
                None => builder,
            }
            .send()
        };

        // No credentials.
        assert_error(
            request(None).await.unwrap(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
        // Wrong admin token.
        assert_error(
            request(Some("Bearer not-the-admin-token".into()))
                .await
                .unwrap(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
        // A valid *user* session token is not an admin token.
        assert_error(
            request(Some(format!("Bearer {}", alice.token)))
                .await
                .unwrap(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
        // Wrong scheme.
        assert_error(
            request(Some(format!("Basic {ADMIN_TOKEN}"))).await.unwrap(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
        // Valid admin token (scheme is case-insensitive).
        for scheme in ["Bearer", "bearer", "BEARER"] {
            let resp = request(Some(format!("{scheme} {ADMIN_TOKEN}")))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{method} {path} with {scheme}"
            );
        }
    }

    // Typed responses with the right token.
    assert!(server.audit().await.in_sync);
    assert_eq!(server.stats().await.write_errors, 0);
}

#[tokio::test]
async fn storage_admin_endpoints_return_503_when_admin_token_is_not_configured() {
    let server = TestServer::start_with_admin_token(None).await;
    let alice = server.register("alice").await;

    let validation = server
        .client
        .get(server.url("/api/v1/storage/validation"))
        .send()
        .await
        .unwrap();
    assert_error(
        validation,
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
    )
    .await;

    // Even a syntactically valid Bearer header (user token or guess) must not unlock them.
    for token in [alice.token.as_str(), ADMIN_TOKEN, ""] {
        let audit = server
            .client
            .post(server.url("/api/v1/storage/audit"))
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_error(
            audit,
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
        )
        .await;
    }

    // The rest of the API is unaffected.
    let me = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
}

#[tokio::test]
async fn drift_reports_never_leak_session_tokens_or_message_bodies() {
    const SECRET_BODY: &str = "TOP-SECRET-PLAINTEXT-BODY-9f3a1c";

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let msg = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": SECRET_BODY }),
        )
        .await;

    // Drift 1: the message vanishes from db-engine.
    server
        .store
        .custom_db()
        .debug_delete_raw_key(format!("msg:{}", msg.id))
        .await
        .unwrap();
    // Drift 2: Bob's session vanishes from db-engine (still valid in Postgres).
    let bob_token_hash = messenger_server::crypto::hash_session_token(&bob.token);
    server
        .store
        .custom_db()
        .debug_delete_raw_key(format!("session:{bob_token_hash}"))
        .await
        .unwrap();

    // Authenticated reads still succeed (Postgres is authoritative) but record mismatches.
    let me = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    let history = server
        .history_ok(&alice.token, msg.conversation_id, "")
        .await;
    assert_eq!(
        history.messages[0].body, SECRET_BODY,
        "clients still see the real body"
    );

    let stats_text = server.stats_text().await;
    let audit_text = server.audit_text().await;

    let stats: ValidationStats = serde_json::from_str(&stats_text).unwrap();
    let audit: AuditReport = serde_json::from_str(&audit_text).unwrap();
    assert!(stats.read_mismatches >= 1, "stats: {stats:?}");
    assert!(!audit.in_sync);
    assert!(
        audit
            .discrepancies
            .iter()
            .any(|d| d.entity_type == "message" && d.entity_id == msg.id.to_string())
    );
    assert!(
        audit
            .discrepancies
            .iter()
            .any(|d| d.entity_type == "session"),
        "audit should flag the missing session: {:?}",
        audit.discrepancies
    );

    for (label, text) in [("validation", &stats_text), ("audit", &audit_text)] {
        for token in [&alice.token, &bob.token, &bob_token_hash] {
            assert!(
                !text.contains(token.as_str()),
                "{label} response leaked a session token or full token hash"
            );
        }
        assert!(
            !text.contains("$argon2id$"),
            "{label} response leaked a password hash"
        );
        assert!(
            !text.contains(SECRET_BODY),
            "{label} response leaked a plaintext message body"
        );
    }
    let combined = format!("{stats_text}{audit_text}");
    assert!(
        combined.contains("<redacted:"),
        "message bodies must be replaced by <redacted:...> markers: {combined}"
    );
}

// ---------------------------------------------------------------------------
// Concurrency
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_direct_conversation_creation_converges_to_one_conversation() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    // Both directions racing against each other.
    let creations = (0..12).map(|i| {
        let (token, peer) = if i % 2 == 0 {
            (&alice.token, "bob")
        } else {
            (&bob.token, "alice")
        };
        server.direct_conversation(token, peer)
    });
    let conversations = join_all(creations).await;

    let ids: BTreeSet<Uuid> = conversations.iter().map(|c| c.id).collect();
    assert_eq!(
        ids.len(),
        1,
        "every racer must receive the same conversation: {ids:?}"
    );
    assert!(conversations.iter().all(|c| c.members.len() == 2));

    for token in [&alice.token, &bob.token] {
        let list: ConversationsListResponse = server
            .client
            .get(server.url("/api/v1/conversations"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list.conversations.len(), 1);
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.conversations_checked, 1);
}

#[tokio::test]
async fn concurrent_message_sends_get_gapless_sequence_numbers_and_stay_in_sync() {
    const SENDS: usize = 20;

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    // The very first sends also race to create the conversation (no pre-creation).
    let sends = (0..SENDS).map(|i| {
        let (token, recipient) = if i % 2 == 0 {
            (&alice.token, bob.user.id)
        } else {
            (&bob.token, alice.user.id)
        };
        server.send_message(
            token,
            json!({ "recipient_id": recipient, "body": format!("concurrent #{i}") }),
        )
    });
    let messages = join_all(sends).await;

    let conv_ids: BTreeSet<Uuid> = messages.iter().map(|m| m.conversation_id).collect();
    assert_eq!(conv_ids.len(), 1, "all sends must land in one conversation");
    let conv_id = *conv_ids.iter().next().unwrap();

    let seqs: BTreeSet<i64> = messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        seqs,
        (1..=SENDS as i64).collect::<BTreeSet<_>>(),
        "seq values must be unique and gapless"
    );

    let history = server.history_ok(&alice.token, conv_id, "?limit=200").await;
    assert_eq!(history.messages.len(), SENDS);
    assert!(!history.has_more);
    assert!(
        history
            .messages
            .iter()
            .enumerate()
            .all(|(i, m)| m.seq == i as i64 + 1),
        "history must be ordered by seq"
    );
    let bodies: BTreeSet<&str> = history.messages.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies.len(), SENDS);

    let convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(convs.conversations.len(), 1);
    assert_eq!(convs.conversations[0].last_seq, SENDS as i64);

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "stats: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "stats: {stats:?}");

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.messages_checked, SENDS);
    assert_eq!(audit.conversations_checked, 1);
}

// ---------------------------------------------------------------------------
// WebSocket behaviour
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_tab_websocket_scopes_connection_frames_to_the_originating_tab() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let mut tab_a = server.connect_ws(&alice.token).await;
    let mut tab_b = server.connect_ws(&alice.token).await;
    let mut bob_ws = server.connect_ws(&bob.token).await;

    // Ping on tab A -> Pong only on tab A.
    ws_send(&mut tab_a, json!({ "type": "ping" })).await;
    assert!(matches!(
        next_ws_frame(&mut tab_a).await,
        ServerWsMessage::Pong
    ));
    assert_no_ws_frame(&mut tab_b, "tab B after tab A ping").await;

    // Invalid JSON -> Error only on tab A.
    tab_a
        .send(WsMsg::Text("this is not json".into()))
        .await
        .unwrap();
    match next_ws_frame(&mut tab_a).await {
        ServerWsMessage::Error {
            code,
            client_msg_id,
            ..
        } => {
            assert_eq!(code, "invalid_frame");
            assert_eq!(client_msg_id, None);
        }
        other => panic!("expected invalid_frame Error, got {other:?}"),
    }
    assert_no_ws_frame(&mut tab_b, "tab B after tab A invalid frame").await;

    // A failing send (empty body) -> Error with the echoed client_msg_id only on tab A.
    ws_send(
        &mut tab_a,
        json!({
            "type": "send_message",
            "client_msg_id": "bad-1",
            "recipient_id": bob.user.id,
            "body": "   "
        }),
    )
    .await;
    match next_ws_frame(&mut tab_a).await {
        ServerWsMessage::Error {
            code,
            client_msg_id,
            message,
        } => {
            assert_eq!(code, "bad_request");
            assert_eq!(client_msg_id.as_deref(), Some("bad-1"));
            assert!(!message.is_empty());
        }
        other => panic!("expected bad_request Error, got {other:?}"),
    }
    assert_no_ws_frame(&mut tab_b, "tab B after tab A send error").await;
    assert_no_ws_frame(&mut bob_ws, "Bob after Alice's rejected send").await;

    // A successful send on tab A -> MessageAck only on tab A; Delivered receipt for
    // every Alice tab; Bob gets the message.
    ws_send(
        &mut tab_a,
        json!({
            "type": "send_message",
            "client_msg_id": "ok-1",
            "recipient_id": bob.user.id,
            "body": "hello from tab A"
        }),
    )
    .await;
    let bob_msg = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected Message for Bob, got {other:?}"),
    };
    assert_eq!(bob_msg.body, "hello from tab A");

    let tab_a_frames = drain_ws_frames(&mut tab_a, NO_FRAME_WINDOW).await;
    let tab_b_frames = drain_ws_frames(&mut tab_b, NO_FRAME_WINDOW).await;
    assert!(
        tab_a_frames.iter().any(|f| matches!(
            f,
            ServerWsMessage::MessageAck { client_msg_id: Some(cid), message }
                if cid == "ok-1" && message.id == bob_msg.id
        )),
        "tab A must receive the MessageAck: {tab_a_frames:?}"
    );
    assert!(
        !tab_b_frames.iter().any(|f| matches!(
            f,
            ServerWsMessage::MessageAck { .. } | ServerWsMessage::Error { .. }
        )),
        "tab B must never receive tab A's MessageAck/Error: {tab_b_frames:?}"
    );
    for (label, frames) in [("tab A", &tab_a_frames), ("tab B", &tab_b_frames)] {
        assert!(
            frames.iter().any(|f| matches!(
                f,
                ServerWsMessage::Delivered { message_id, .. } if *message_id == bob_msg.id
            )),
            "{label} must see the Delivered receipt: {frames:?}"
        );
    }

    // A message from the peer reaches BOTH tabs.
    ws_send(
        &mut bob_ws,
        json!({
            "type": "send_message",
            "conversation_id": bob_msg.conversation_id,
            "body": "reply to both tabs"
        }),
    )
    .await;
    let mut seen = Vec::new();
    for (label, tab) in [("tab A", &mut tab_a), ("tab B", &mut tab_b)] {
        match next_ws_frame(tab).await {
            ServerWsMessage::Message { message } => {
                assert_eq!(message.body, "reply to both tabs", "{label}");
                assert_eq!(message.sender_id, bob.user.id, "{label}");
                seen.push(message.id);
            }
            other => panic!("expected Message on {label}, got {other:?}"),
        }
    }
    assert_eq!(seen[0], seen[1], "both tabs get the same message");

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn logout_disconnects_only_the_revoked_sessions_websockets() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let second_login = server.login("alice").await;
    assert_ne!(alice.token, second_login.token);

    let mut revoked_tab_1 = server.connect_ws(&alice.token).await;
    let mut revoked_tab_2 = server.connect_ws(&alice.token).await;
    let mut other_session = server.connect_ws(&second_login.token).await;

    let logout = server
        .client
        .post(server.url("/api/v1/auth/logout"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    expect_ws_closed(&mut revoked_tab_1).await;
    expect_ws_closed(&mut revoked_tab_2).await;

    // The other session (different token) stays connected and functional.
    ws_send(&mut other_session, json!({ "type": "ping" })).await;
    assert!(matches!(
        next_ws_frame(&mut other_session).await,
        ServerWsMessage::Pong
    ));

    // The revoked token can no longer open a socket (HTTP 401 during the handshake).
    let err = connect_async(ws_bearer_request(&server.ws_url, &alice.token))
        .await
        .expect_err("revoked token must be rejected");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 handshake error, got {other:?}"),
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.sessions_checked, 1);
}

#[tokio::test]
async fn websocket_rejects_missing_invalid_and_non_ascii_tokens_with_401() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    for url in [
        server.ws_url.clone(),
        // Long-lived bearer token in query string is no longer accepted.
        format!("{}?token={}", server.ws_url, alice.token),
        format!("{}?ticket=", server.ws_url),
        format!("{}?ticket=definitely-not-a-ticket", server.ws_url),
        // Non-ASCII UTF-8 (percent-encoded `é`) must not panic ticket handling.
        format!("{}?ticket=aaaaaaa%C3%A9x", server.ws_url),
    ] {
        let err = connect_async(url.as_str())
            .await
            .expect_err("handshake must be rejected");
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{url}");
            }
            other => panic!("expected HTTP 401 for {url}, got {other:?}"),
        }
    }

    // The server is still healthy and a valid token still connects.
    let health = server
        .client
        .get(server.url("/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let mut ws = server.connect_ws(&alice.token).await;
    let _ = ws.close(None).await;
}

// ---------------------------------------------------------------------------
// HTTP edge cases & security
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_issues_new_tokens_and_bearer_scheme_is_case_insensitive() {
    let server = TestServer::start().await;
    let registered = server.register("alice").await;

    // Login rejects leading/trailing whitespace instead of silently trimming it.
    let padded = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "  ALICE ", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(padded.status(), StatusCode::BAD_REQUEST);

    // Login is case-insensitive on the username and issues a fresh working token.
    let session = server.login("ALICE").await;
    assert_eq!(session.user.id, registered.user.id);
    assert_eq!(session.user.username, "alice");
    assert_ne!(session.token, registered.token);

    for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
        let me = server
            .client
            .get(server.url("/api/v1/users/me"))
            .header("Authorization", format!("{scheme} {}", session.token))
            .send()
            .await
            .unwrap();
        assert_eq!(me.status(), StatusCode::OK, "scheme {scheme}");
        let user: Value = me.json().await.unwrap();
        assert_eq!(user["id"], registered.user.id.to_string());
    }

    // Malformed Authorization headers are rejected.
    for header in [
        format!("Basic {}", session.token),
        format!("Bearer {} extra", session.token),
        format!("Bearer  {}x ", session.token.replace('-', " ")),
        "Bearer".to_string(),
        "Bearer ".to_string(),
        session.token.clone(),
    ] {
        let resp = server
            .client
            .get(server.url("/api/v1/users/me"))
            .header("Authorization", &header)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "header {header:?}");
    }

    // Unknown user returns 401 (not 404) to prevent username enumeration; invalid syntax returns 400.
    let unknown = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "nobody", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_error(unknown, StatusCode::UNAUTHORIZED, "unauthorized").await;
    let invalid = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "bad name!", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_error(invalid, StatusCode::BAD_REQUEST, "bad_request").await;

    // Both sessions are valid independently; logging one out leaves the other.
    let logout = server
        .client
        .post(server.url("/api/v1/auth/logout"))
        .bearer_auth(&registered.token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let still_ok = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&session.token)
        .send()
        .await
        .unwrap();
    assert_eq!(still_ok.status(), StatusCode::OK);

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn input_validation_rejects_nul_bytes_oversized_bodies_and_unicode_lookalike_usernames() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    // Kelvin sign (U+212A) lowercases to ASCII `k`; it must be rejected, not folded.
    let kelvin = server
        .client
        .post(server.url("/api/v1/users/register"))
        .json(&json!({ "username": "\u{212A}evin", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_error(kelvin, StatusCode::BAD_REQUEST, "bad_request").await;
    // ...and nothing was created under the folded name.
    let kevin = server.register("kevin").await;
    assert_eq!(kevin.user.username, "kevin");

    let send = |body: Value| {
        server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&body)
            .send()
    };

    // NUL byte in the body.
    let nul = send(json!({ "recipient_id": bob.user.id, "body": "hi\u{0}there" }))
        .await
        .unwrap();
    assert_error(nul, StatusCode::BAD_REQUEST, "bad_request").await;

    // Whitespace-only body.
    let blank = send(json!({ "recipient_id": bob.user.id, "body": " \t\n" }))
        .await
        .unwrap();
    assert_error(blank, StatusCode::BAD_REQUEST, "bad_request").await;

    // Body size limit: exactly 16 KiB is accepted, one byte more is rejected.
    let max_body = "a".repeat(16 * 1024);
    let ok = send(json!({ "recipient_id": bob.user.id, "body": max_body }))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);
    let stored: Message = ok.json().await.unwrap();
    assert_eq!(stored.body.len(), 16 * 1024);
    let too_big = send(json!({ "recipient_id": bob.user.id, "body": "a".repeat(16 * 1024 + 1) }))
        .await
        .unwrap();
    assert_error(too_big, StatusCode::BAD_REQUEST, "bad_request").await;

    // Invalid content types.
    for content_type in ["", "text/plain\u{7}", "caf\u{e9}/plain", &"x".repeat(65)] {
        let resp = send(json!({
            "recipient_id": bob.user.id,
            "body": "hello",
            "content_type": content_type
        }))
        .await
        .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // Overlong / control-character client_msg_id.
    for client_msg_id in ["x".repeat(129), "bad\nid".to_string()] {
        let resp = send(json!({
            "recipient_id": bob.user.id,
            "body": "hello",
            "client_msg_id": client_msg_id
        }))
        .await
        .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // Neither recipient nor conversation.
    let neither = send(json!({ "body": "to nobody" })).await.unwrap();
    assert_error(neither, StatusCode::BAD_REQUEST, "bad_request").await;

    // Conflicting peer identifiers for direct conversation creation.
    let conflicting = server
        .client
        .post(server.url("/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_user_id": bob.user.id, "peer_username": "kevin" }))
        .send()
        .await
        .unwrap();
    assert_error(conflicting, StatusCode::BAD_REQUEST, "bad_request").await;

    // Only the one valid 16 KiB message made it into storage, and both stores agree.
    let conv = server.direct_conversation(&alice.token, "bob").await;
    let history = server.history_ok(&alice.token, conv.id, "").await;
    assert_eq!(history.messages.len(), 1);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.messages_checked, 1);
}

#[tokio::test]
async fn history_pagination_has_more_and_cursor_validation() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let _bob = server.register("bob").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;
    for i in 1..=5 {
        server
            .send_message(
                &alice.token,
                json!({ "conversation_id": conv.id, "body": format!("m{i}") }),
            )
            .await;
    }

    let page = |resp: MessagesListResponse| {
        (
            resp.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
            resp.has_more,
        )
    };

    // Forward pagination with after_seq.
    assert_eq!(
        page(server.history_ok(&alice.token, conv.id, "?limit=2").await),
        (vec![1, 2], true)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?after_seq=2&limit=2")
                .await
        ),
        (vec![3, 4], true)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?after_seq=4&limit=2")
                .await
        ),
        (vec![5], false)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?after_seq=5")
                .await
        ),
        (vec![], false)
    );

    // Backwards pagination with before_seq returns the newest page in ascending order.
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?before_seq=6&limit=2")
                .await
        ),
        (vec![4, 5], true)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?before_seq=4&limit=2")
                .await
        ),
        (vec![2, 3], true)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?before_seq=2&limit=2")
                .await
        ),
        (vec![1], false)
    );
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?before_seq=1")
                .await
        ),
        (vec![], false)
    );
    // Exactly `limit` items remaining is not "more".
    assert_eq!(
        page(
            server
                .history_ok(&alice.token, conv.id, "?before_seq=3&limit=2")
                .await
        ),
        (vec![1, 2], false)
    );

    // Oversized limits are clamped (not rejected).
    let clamped = server
        .history_ok(&alice.token, conv.id, "?limit=100000")
        .await;
    assert_eq!(clamped.messages.len(), 5);
    assert!(!clamped.has_more);

    // Invalid cursors / limits.
    for query in [
        "?after_seq=-1",
        "?before_seq=-1",
        "?before_seq=-9223372036854775808",
        "?limit=0",
        "?after_seq=1&before_seq=5",
    ] {
        let resp = server.history(&alice.token, conv.id, query).await;
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }
    // Non-numeric values are rejected by query extraction.
    let resp = server.history(&alice.token, conv.id, "?limit=abc").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = server.history(&alice.token, conv.id, "?limit=-1").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn health_reports_status_without_leaking_the_custom_db_path() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let mut ws = server.connect_ws(&alice.token).await;

    let resp = server
        .client
        .get(server.url("/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = resp.text().await.unwrap();
    let health: Value = serde_json::from_str(&text).unwrap();

    assert_eq!(health["status"], "ok");
    assert_eq!(health["postgres"], "connected");
    assert_eq!(health["online_users"], 1);
    assert!(health["custom_db_file_bytes"].as_u64().is_some());
    assert!(health.get("custom_db_path").is_none(), "health: {health}");
    assert!(
        !text.contains(server.custom_db_path.to_string_lossy().as_ref()),
        "health must not reveal the on-disk custom db location: {text}"
    );

    let _ = ws.close(None).await;
}

// ---------------------------------------------------------------------------
// Restart persistence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restart_reopens_postgres_and_custom_db_and_audit_stays_in_sync() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let mut bob_ws = server.connect_ws(&bob.token).await;
    let live = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": "delivered live" }),
        )
        .await;
    assert!(matches!(
        next_ws_frame(&mut bob_ws).await,
        ServerWsMessage::Message { .. }
    ));
    let _ = bob_ws.close(None).await;
    drop(bob_ws);
    wait_until_offline(&server, 0).await;
    server
        .send_message(
            &alice.token,
            json!({ "conversation_id": live.conversation_id, "body": "left undelivered" }),
        )
        .await;
    assert!(server.audit().await.in_sync);

    // "Crash-free restart": stop serving, drain + close both stores.
    server.server_task.abort();
    server.store.shutdown().await;
    server.store.postgres().pool().close().await;
    // The advisory file lock is released by shutdown, so the same file can be reopened.
    let reopened = open_store(&server.db_url, &server.custom_db_path).await;
    reopened
        .migrate()
        .await
        .expect("re-running migrations is a no-op");

    let audit = reopened
        .run_full_audit()
        .await
        .expect("audit after restart");
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.users_checked, 2);
    assert_eq!(audit.sessions_checked, 2);
    assert_eq!(audit.conversations_checked, 1);
    assert_eq!(audit.messages_checked, 2);

    // A fresh server on top of the reopened stores serves the persisted data, and the
    // offline message is still queued for Bob.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let restarted = spawn_app(listener, reopened.clone(), Some(ADMIN_TOKEN.into()));
    let base = format!("http://{addr}");

    let relogin: AuthResponse = server
        .client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "bob", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(relogin.user.id, bob.user.id);

    let history: MessagesListResponse = server
        .client
        .get(format!(
            "{base}/api/v1/conversations/{}/messages",
            live.conversation_id
        ))
        .bearer_auth(&relogin.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bodies: Vec<&str> = history.messages.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies, vec!["delivered live", "left undelivered"]);
    assert!(history.messages[0].delivered_at.is_some());
    assert!(history.messages[1].delivered_at.is_none());

    let (mut ws, _) = connect_async(ws_bearer_request(&format!("ws://{addr}/ws"), &relogin.token))
        .await
        .unwrap();
    assert!(matches!(
        next_ws_frame(&mut ws).await,
        ServerWsMessage::Connected { .. }
    ));
    match next_ws_frame(&mut ws).await {
        ServerWsMessage::Message { message } => assert_eq!(message.body, "left undelivered"),
        other => panic!("expected queued offline message after restart, got {other:?}"),
    }
    let _ = ws.close(None).await;

    let audit = reopened.run_full_audit().await.unwrap();
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);

    restarted.abort();
    reopened.shutdown().await;
}

// ---------------------------------------------------------------------------
// Single-port static hosting & startup Postgres-to-db-engine backfill
// ---------------------------------------------------------------------------

#[tokio::test]
async fn static_frontend_serving_and_api_404_guard() {
    let server = TestServer::start().await;
    let outer_dir = tempfile::tempdir().expect("tempdir for static root and outside secret");
    let static_dir = outer_dir.path().join("dist");
    std::fs::create_dir(&static_dir).unwrap();
    std::fs::write(
        static_dir.join("index.html"),
        "<!doctype html><html><body><div id=\"root\">SPA</div></body></html>",
    )
    .unwrap();
    std::fs::write(
        static_dir.join("app.js"),
        "console.log('messenger');",
    )
    .unwrap();
    std::fs::write(static_dir.join(".env"), "SECRET_KEY=do-not-serve").unwrap();
    std::fs::create_dir(static_dir.join(".git")).unwrap();
    std::fs::write(static_dir.join(".git").join("config"), "[core]").unwrap();

    let outside_secret = outer_dir.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, "OUTSIDE-SECRET-DATA").unwrap();
    let outside_dir = outer_dir.path().join("outside_dir");
    std::fs::create_dir(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("leak.txt"), "OUTSIDE-DIR-LEAK").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, static_dir.join("escape.txt")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, static_dir.join("escape_dir")).unwrap();
    }

    let state = AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()));
    let app = messenger_server::routes::build_router_with_options(
        state,
        None,
        Some(&static_dir),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Root serves index.html with security headers including CSP.
    let root = server.client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(root.status(), StatusCode::OK);
    assert_eq!(
        root.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        root.headers().get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("strict-origin")
    );
    assert_eq!(
        root.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let csp = root
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("content-security-policy header");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(root.text().await.unwrap().contains("SPA"));

    // Static asset is served directly.
    let asset = server
        .client
        .get(format!("{base}/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(asset.status(), StatusCode::OK);
    assert!(asset.text().await.unwrap().contains("messenger"));

    // Client-side SPA route falls back to index.html.
    let spa = server
        .client
        .get(format!("{base}/chat/some-thread"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa.status(), StatusCode::OK);
    assert!(spa.text().await.unwrap().contains("SPA"));

    // Dotfiles (raw and percent-encoded) MUST return 404, never file contents or SPA index.html.
    for path in ["/.env", "/%2eenv", "/.git/config", "/%2egit/config"] {
        let resp = server.client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {path} must be 404");
        let body = resp.text().await.unwrap();
        assert!(!body.contains("SECRET_KEY"));
        assert!(!body.contains("[core]"));
    }

    // Symlink escapes MUST return 404 and never leak outside files or directory presence.
    #[cfg(unix)]
    for path in ["/escape.txt", "/escape_dir/leak.txt", "/escape_dir/nonexistent.txt"] {
        let resp = server.client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "symlink {path} must be 404");
        let body = resp.text().await.unwrap();
        assert!(!body.contains("OUTSIDE-"));
    }

    // /api, /api/, and unknown /api/* routes MUST return 404 JSON with Cache-Control: no-store.
    for path in ["/api", "/api/", "/api/v1/does-not-exist"] {
        let missing_api = server
            .client
            .get(format!("{base}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            missing_api.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "{path} must set Cache-Control: no-store"
        );
        assert_error(missing_api, StatusCode::NOT_FOUND, "not_found").await;
    }

    // Known health endpoint still responds JSON 200.
    let health = server
        .client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    task.abort();
}

#[tokio::test]
async fn startup_backfill_rebuilds_empty_custom_db_from_postgres() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let mut bob_ws = server.connect_ws(&bob.token).await;
    let live = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": "delivered before restart" }),
        )
        .await;
    assert!(matches!(
        next_ws_frame(&mut bob_ws).await,
        ServerWsMessage::Message { .. }
    ));
    let read_resp = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/read",
            live.conversation_id
        )))
        .bearer_auth(&bob.token)
        .json(&json!({ "seq": live.seq }))
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);

    let _ = bob_ws.close(None).await;
    drop(bob_ws);
    wait_until_offline(&server, 0).await;

    server
        .send_message(
            &alice.token,
            json!({ "conversation_id": live.conversation_id, "body": "pending offline" }),
        )
        .await;

    // Simulate an ephemeral container restart: same Postgres DB, brand-new empty db-engine file.
    server.server_task.abort();
    server.store.shutdown().await;
    server.store.postgres().pool().close().await;

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_custom_db = fresh_dir.path().join("ephemeral_custom.db");
    let reopened = open_store(&server.db_url, &fresh_custom_db).await;

    let summary = reopened
        .backfill_custom_db_if_empty()
        .await
        .expect("backfill into empty custom db");
    assert!(!summary.skipped);
    assert_eq!(summary.users, 2);
    assert_eq!(summary.sessions, 2);
    assert_eq!(summary.conversations, 1);
    assert_eq!(summary.messages, 2);
    assert_eq!(summary.read_cursors, 1);

    // Calling backfill again when complete must be a no-op.
    let second = reopened
        .backfill_custom_db_if_empty()
        .await
        .expect("second backfill call");
    assert!(second.skipped);

    // Shadow-verified conversation summaries must reflect Bob's backfilled read cursor (1 read, 1 unread).
    let bob_summaries = reopened
        .list_user_conversation_summaries(bob.user.id)
        .await
        .expect("list bob summaries after backfill");
    assert_eq!(bob_summaries.len(), 1);
    assert_eq!(bob_summaries[0].last_read_seq, 1);
    assert_eq!(bob_summaries[0].unread_count, 1);
    let stats_after_backfill = reopened.validation_stats();
    assert_eq!(
        stats_after_backfill.read_mismatches, 0,
        "summary read mismatch after backfill: {stats_after_backfill:?}"
    );

    // Full 1-to-1 audit must now be 100% in sync, including delivered vs undelivered and read cursors.
    let audit = reopened.run_full_audit().await.unwrap();
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.users_checked, 2);
    assert_eq!(audit.sessions_checked, 2);
    assert_eq!(audit.conversations_checked, 1);
    assert_eq!(audit.messages_checked, 2);
    reopened.shutdown().await;

    // Simulate a mid-backfill crash: partial user written + meta:backfill_state = "in_progress".
    let crashed_custom_db = fresh_dir.path().join("crashed_custom.db");
    let partial = open_store(&server.db_url, &crashed_custom_db).await;
    partial.custom_db().set_backfill_state("in_progress").await.unwrap();
    partial.custom_db().put_user(alice.user.clone()).await.unwrap();
    partial.custom_db().flush().await.unwrap();

    let recovered = partial
        .backfill_custom_db_if_empty()
        .await
        .expect("resume interrupted backfill");
    assert!(!recovered.skipped);
    assert_eq!(recovered.users, 2);
    assert_eq!(recovered.messages, 2);
    assert_eq!(recovered.read_cursors, 1);
    let audit_after_crash = partial.run_full_audit().await.unwrap();
    assert!(
        audit_after_crash.in_sync,
        "discrepancies after crash recovery: {:?}",
        audit_after_crash.discrepancies
    );

    partial.shutdown().await;
}

#[tokio::test]
async fn unified_multi_surface_sync_own_message_fanout_read_cursors_and_summaries() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;

    // Alice opens two surfaces (e.g., Web + CLI). Bob is offline initially.
    let mut alice_a = server.connect_ws(&alice.token).await;
    let mut alice_b = server.connect_ws(&alice.token).await;

    // 1. WS send on surface A -> A gets MessageAck (no duplicate Message), B gets Message,
    // and `delivered_at` remains None because Bob is offline.
    ws_send(
        &mut alice_a,
        json!({
            "type": "send_message",
            "client_msg_id": "sync-1",
            "recipient_id": bob.user.id,
            "body": "first from surface A"
        }),
    )
    .await;

    let msg1 = match next_ws_frame(&mut alice_a).await {
        ServerWsMessage::MessageAck {
            client_msg_id,
            message,
        } => {
            assert_eq!(client_msg_id.as_deref(), Some("sync-1"));
            assert!(message.delivered_at.is_none());
            message
        }
        other => panic!("expected MessageAck on surface A, got {other:?}"),
    };
    assert_no_ws_frame(&mut alice_a, "surface A must not get duplicate Message").await;

    match next_ws_frame(&mut alice_b).await {
        ServerWsMessage::Message { message } => {
            assert_eq!(message.id, msg1.id);
            assert_eq!(message.body, "first from surface A");
            assert!(message.delivered_at.is_none());
        }
        other => panic!("expected own-message echo on surface B, got {other:?}"),
    }

    // 2. HTTP send by Alice -> BOTH live surfaces receive Message.
    let msg2 = server
        .send_message(
            &alice.token,
            json!({
                "conversation_id": msg1.conversation_id,
                "body": "second via HTTP"
            }),
        )
        .await;
    assert_eq!(msg2.seq, 2);
    for (label, ws) in [("surface A", &mut alice_a), ("surface B", &mut alice_b)] {
        match next_ws_frame(ws).await {
            ServerWsMessage::Message { message } => {
                assert_eq!(message.id, msg2.id, "{label} received wrong message");
            }
            other => panic!("{label} expected HTTP echo Message, got {other:?}"),
        }
    }

    // 3. Conversation summaries include last_message, last_read_seq, and unread_count.
    let bob_convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_convs.conversations.len(), 1);
    assert_eq!(bob_convs.conversations[0].last_read_seq, 0);
    assert_eq!(bob_convs.conversations[0].unread_count, 2);
    assert_eq!(
        bob_convs.conversations[0]
            .last_message
            .as_ref()
            .map(|m| m.body.as_str()),
        Some("second via HTTP")
    );

    // Alice's own sent messages must never show as unread for Alice.
    let alice_convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_convs.conversations[0].unread_count, 0);

    // 4. Security & validation checks on read cursor endpoint.
    let forbidden = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/read",
            msg1.conversation_id
        )))
        .bearer_auth(&carol.token)
        .json(&json!({ "seq": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let negative = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/read",
            msg1.conversation_id
        )))
        .bearer_auth(&bob.token)
        .json(&json!({ "seq": -1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(negative.status(), StatusCode::BAD_REQUEST);

    // 5. Bob connects two surfaces (receives queued offline messages + Alice gets Delivered).
    let mut bob_a = server.connect_ws(&bob.token).await;
    let _ = drain_ws_frames(&mut bob_a, NO_FRAME_WINDOW).await;
    let mut bob_b = server.connect_ws(&bob.token).await;
    let _ = drain_ws_frames(&mut bob_b, NO_FRAME_WINDOW).await;
    let _ = drain_ws_frames(&mut alice_a, NO_FRAME_WINDOW).await;
    let _ = drain_ws_frames(&mut alice_b, NO_FRAME_WINDOW).await;

    // Bob marks seq 1 read via HTTP -> both Bob surfaces get ReadUpdated; Alice gets NOTHING.
    let read_resp = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/read",
            msg1.conversation_id
        )))
        .bearer_auth(&bob.token)
        .json(&json!({ "seq": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);
    let cursor: Value = read_resp.json().await.unwrap();
    assert_eq!(cursor["last_read_seq"], 1);

    for (label, ws) in [("bob_a", &mut bob_a), ("bob_b", &mut bob_b)] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ReadUpdated {
                conversation_id,
                user_id,
                last_read_seq,
            } => {
                assert_eq!(conversation_id, msg1.conversation_id, "{label}");
                assert_eq!(user_id, bob.user.id, "{label}");
                assert_eq!(last_read_seq, 1, "{label}");
            }
            other => panic!("{label} expected ReadUpdated, got {other:?}"),
        }
    }
    assert_no_ws_frame(&mut alice_a, "Alice must not receive Bob's ReadUpdated").await;

    // Monotonicity: attempting to rewind to 0 leaves cursor at 1.
    let rewind: Value = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/read",
            msg1.conversation_id
        )))
        .bearer_auth(&bob.token)
        .json(&json!({ "seq": 0 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rewind["last_read_seq"], 1);

    // Clamping via WS mark_read: huge seq is clamped to conversation.last_seq (2).
    ws_send(
        &mut bob_a,
        json!({
            "type": "mark_read",
            "conversation_id": msg1.conversation_id,
            "seq": 999_999
        }),
    )
    .await;
    for (label, ws) in [("bob_a", &mut bob_a), ("bob_b", &mut bob_b)] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ReadUpdated { last_read_seq, .. } => {
                assert_eq!(last_read_seq, 2, "{label} should be clamped to last_seq=2");
            }
            other => panic!("{label} expected clamped ReadUpdated, got {other:?}"),
        }
    }

    // Bob's conversation summary now reports unread_count == 0.
    let bob_after: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_after.conversations[0].last_read_seq, 2);
    assert_eq!(bob_after.conversations[0].unread_count, 0);

    // Verify 1-to-1 parity between PostgreSQL and db-engine (including read cursors).
    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "stats: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "stats: {stats:?}");
    assert_eq!(stats.read_errors, 0, "stats: {stats:?}");

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn rejects_padded_usernames_and_invisible_only_unicode_messages() {
    let server = TestServer::start().await;

    // Leading/trailing whitespace in usernames must be rejected with 400 (not trimmed).
    for bad_username in [" alice", "alice ", "  alice  ", "\talice"] {
        let resp = server
            .client
            .post(server.url("/api/v1/users/register"))
            .json(&json!({ "username": bad_username, "password": TEST_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for username {bad_username:?}"
        );
    }

    // Valid mixed-case ASCII username still normalizes to lowercase.
    let alice = server.register("Alice_Valid").await;
    assert_eq!(alice.user.username, "alice_valid");
    let bob = server.register("bob_valid").await;

    // Invisible-only Unicode payloads must be rejected over REST with 400.
    let invisible_bodies = [
        "\u{200b}",
        "\u{200b}\u{200c}\u{200d}",
        "\u{feff}",
        "\u{3164}",
        "\u{2800}",
        " \u{00a0}\u{200b}\u{feff} ",
    ];
    for body in invisible_bodies {
        let resp = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&json!({ "recipient_id": bob.user.id, "body": body }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for invisible-only body {body:?}"
        );
    }

    // Invisible-only payloads must also be rejected over WebSocket.
    let mut alice_ws = server.connect_ws(&alice.token).await;
    ws_send(
        &mut alice_ws,
        json!({
            "type": "send_message",
            "client_msg_id": "inv-1",
            "recipient_id": bob.user.id,
            "body": "\u{200b}\u{feff}"
        }),
    )
    .await;
    match next_ws_frame(&mut alice_ws).await {
        ServerWsMessage::Error {
            client_msg_id,
            code,
            ..
        } => {
            assert_eq!(client_msg_id.as_deref(), Some("inv-1"));
            assert_eq!(code, "bad_request");
        }
        other => panic!("expected bad_request WS error for invisible body, got {other:?}"),
    }

    // Visible text containing ZWSP or ZWJ emojis is still preserved verbatim.
    let zwj_msg = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": "a\u{200b}b 👨‍👩‍👧‍👦" }),
        )
        .await;
    assert_eq!(zwj_msg.body, "a\u{200b}b 👨‍👩‍👧‍👦");

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn image_transfer_byte_for_byte_all_formats_large_payload_ws_and_parity() {
    use messenger_server::models::{AttachmentMeta, sha256_hex};

    let server = TestServer::start().await;
    let alice = server.register("alice_img").await;
    let bob = server.register("bob_img").await;

    let conv = server.direct_conversation(&alice.token, "bob_img").await;
    let mut bob_ws = server.connect_ws(&bob.token).await;

    // Construct deterministic binary fixtures covering all 4 supported raster formats
    // (each containing every byte value 0x00..=0xFF) plus a 2.5 MiB large PNG.
    let all_256: Vec<u8> = (0u8..=255).collect();

    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    for _ in 0..8 {
        png_bytes.extend_from_slice(&all_256);
    }

    let mut jpeg_bytes = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10];
    jpeg_bytes.extend_from_slice(b"Exif\0\0MM\0*");
    jpeg_bytes.extend_from_slice(&all_256);
    jpeg_bytes.extend_from_slice(&[0xFF, 0xD9]);

    let mut gif_bytes = b"GIF89a\x01\x00\x01\x00\x80\x00\x00".to_vec();
    gif_bytes.extend_from_slice(&all_256);
    gif_bytes.push(0x3B);

    let mut webp_bytes = b"RIFF\x00\x01\x00\x00WEBPVP8 ".to_vec();
    webp_bytes.extend_from_slice(&all_256);

    // 2.5 MiB binary PNG (exceeds Axum's default 2 MiB limit, verifying the 10 MiB image limit).
    let mut large_png = Vec::with_capacity(2_600_000);
    large_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut prng: u32 = 0xCAFE_BABE;
    while large_png.len() < 2_600_000 {
        prng = prng.wrapping_mul(1664525).wrapping_add(1013904223);
        large_png.push((prng >> 24) as u8);
    }

    let fixtures: [(&str, &str, &str, &Vec<u8>, bool); 5] = [
        ("../../evil/all_256.png", "all_256.png", "image/png", &png_bytes, false),
        ("vacation.jpg", "vacation.jpg", "image/jpeg", &jpeg_bytes, true),
        ("anim.gif", "anim.gif", "image/gif", &gif_bytes, false),
        ("modern.webp", "modern.webp", "image/webp", &webp_bytes, true),
        ("large_2_5mb.png", "large_2_5mb.png", "image/png", &large_png, false),
    ];

    let mut uploaded_records: Vec<(AttachmentMeta, &Vec<u8>)> = Vec::new();

    for (idx, (raw_name, expected_name, expected_ct, payload, use_ws)) in fixtures.iter().enumerate() {
        let upload_resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/images", conv.id)))
            .bearer_auth(&alice.token)
            .header("Content-Type", "application/octet-stream")
            .header("X-Filename", *raw_name)
            .body((*payload).clone())
            .send()
            .await
            .expect("upload image");
        assert_eq!(
            upload_resp.status(),
            StatusCode::CREATED,
            "upload failed for {raw_name}"
        );
        let meta: AttachmentMeta = upload_resp.json().await.expect("parse AttachmentMeta");
        assert_eq!(meta.conversation_id, conv.id);
        assert_eq!(meta.uploader_id, alice.user.id);
        assert_eq!(meta.content_type, *expected_ct);
        assert_eq!(meta.filename, *expected_name);
        assert_eq!(meta.byte_size as usize, payload.len());
        assert_eq!(meta.sha256, sha256_hex(payload));

        // Send message over either HTTP (empty caption for even idx) or WebSocket (with caption).
        if *use_ws {
            let mut alice_ws = server.connect_ws(&alice.token).await;
            ws_send(
                &mut alice_ws,
                json!({
                    "type": "send_message",
                    "client_msg_id": format!("img-ws-{idx}"),
                    "conversation_id": conv.id,
                    "body": format!("caption #{idx}"),
                    "attachment_id": meta.id
                }),
            )
            .await;
            loop {
                match next_ws_frame(&mut alice_ws).await {
                    ServerWsMessage::MessageAck { message, .. } => {
                        assert_eq!(message.attachment.as_ref(), Some(&meta));
                        assert_eq!(message.body, format!("caption #{idx}"));
                        break;
                    }
                    ServerWsMessage::Delivered { .. } => continue,
                    other => panic!("expected MessageAck for image WS send, got {other:?}"),
                }
            }
            let _ = alice_ws.close(None).await;
        } else {
            let sent = server
                .send_message(
                    &alice.token,
                    json!({
                        "conversation_id": conv.id,
                        "body": "",
                        "attachment_id": meta.id
                    }),
                )
                .await;
            assert_eq!(sent.attachment.as_ref(), Some(&meta));
            assert_eq!(sent.content_type, *expected_ct);
            assert_eq!(sent.body, "");
        }

        // Bob receives the live message frame carrying exact AttachmentMeta.
        let received = match next_ws_frame(&mut bob_ws).await {
            ServerWsMessage::Message { message } => message,
            other => panic!("Bob expected live image Message frame, got {other:?}"),
        };
        assert_eq!(received.attachment.as_ref(), Some(&meta));

        // Bob downloads raw bytes and verifies 100% byte-for-byte identity + headers.
        let dl = server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
            .bearer_auth(&bob.token)
            .send()
            .await
            .expect("download attachment");
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(
            dl.headers().get("content-type").and_then(|v| v.to_str().ok()),
            Some(*expected_ct)
        );
        assert_eq!(
            dl.headers()
                .get("x-content-sha256")
                .and_then(|v| v.to_str().ok()),
            Some(meta.sha256.as_str())
        );
        assert_eq!(
            dl.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let csp = dl
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("default-src 'none'") && csp.contains("sandbox"));

        let downloaded = dl.bytes().await.expect("read downloaded bytes");
        assert_eq!(
            downloaded.len(),
            payload.len(),
            "byte length mismatch for {expected_name}"
        );
        assert_eq!(
            downloaded.as_ref(),
            payload.as_slice(),
            "exact byte-for-byte mismatch for {expected_name}"
        );
        assert_eq!(sha256_hex(&downloaded), meta.sha256);

        uploaded_records.push((meta, *payload));
    }

    let _ = bob_ws.close(None).await;

    // History & conversation summaries must include AttachmentMeta cleanly.
    let history = server.history_ok(&bob.token, conv.id, "").await;
    assert_eq!(history.messages.len(), 5);
    for (msg, (meta, _)) in history.messages.iter().zip(&uploaded_records) {
        assert_eq!(msg.attachment.as_ref(), Some(meta));
    }

    // Full PostgreSQL <-> db-engine audit must confirm 100% parity across all 5 images.
    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "stats: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "stats: {stats:?}");
    assert_eq!(stats.read_errors, 0, "stats: {stats:?}");

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.attachments_checked, 5);
    assert_eq!(audit.messages_checked, 5);

    // Wipe db-engine and verify startup backfill reproduces every image byte-for-byte.
    server.server_task.abort();
    server.store.shutdown().await;
    server.store.postgres().pool().close().await;

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_custom_db = fresh_dir.path().join("backfilled_images.db");
    let reopened = open_store(&server.db_url, &fresh_custom_db).await;

    let backfill = reopened
        .backfill_custom_db_if_empty()
        .await
        .expect("backfill images into fresh custom db");
    assert!(!backfill.skipped);
    assert_eq!(backfill.attachments, 5);
    assert_eq!(backfill.messages, 5);

    for (meta, expected_bytes) in &uploaded_records {
        let from_custom = reopened
            .custom_db()
            .get_attachment(meta.id)
            .await
            .unwrap()
            .expect("backfilled attachment in db-engine");
        assert_eq!(from_custom.meta, *meta);
        assert_eq!(
            from_custom.data.as_slice(),
            expected_bytes.as_slice(),
            "backfilled db-engine bytes diverged for {}",
            meta.filename
        );
    }

    let audit_after = reopened.run_full_audit().await.unwrap();
    assert!(
        audit_after.in_sync,
        "audit after image backfill failed: {:?}",
        audit_after.discrepancies
    );
    assert_eq!(audit_after.attachments_checked, 5);
    reopened.shutdown().await;
}

#[tokio::test]
async fn image_transfer_security_rejects_svg_spoofed_oversized_unauthorized_and_redacts_drift() {
    use messenger_server::models::{AttachmentMeta, MAX_IMAGE_BYTES};

    let server = TestServer::start().await;
    let alice = server.register("alice_sec_img").await;
    let bob = server.register("bob_sec_img").await;
    let carol = server.register("carol_sec_img").await;

    let conv_ab = server.direct_conversation(&alice.token, "bob_sec_img").await;
    let conv_ac = server.direct_conversation(&alice.token, "carol_sec_img").await;

    // 1. SVG (even spoofed as image/png), HTML, plain text, and empty payloads MUST be rejected.
    let bad_payloads: [(&str, &[u8]); 4] = [
        ("svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"),
        ("html", b"<html><body>not an image</body></html>"),
        ("text", b"just plain text"),
        ("empty", b""),
    ];
    for (label, data) in bad_payloads {
        let resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/images", conv_ab.id)))
            .bearer_auth(&alice.token)
            .header("Content-Type", "image/png")
            .body(data.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {label}"
        );
    }

    // 2. Oversized image (10 MiB + 1 byte) MUST be rejected.
    let mut too_big = vec![0u8; MAX_IMAGE_BYTES + 1];
    too_big[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let big_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", conv_ab.id)))
        .bearer_auth(&alice.token)
        .body(too_big)
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            big_resp.status(),
            StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE
        ),
        "expected 400 or 413 for >10 MiB upload, got {}",
        big_resp.status()
    );

    // 3. Non-member Carol cannot upload into Alice<->Bob's conversation.
    let valid_png = b"\x89PNG\r\n\x1a\nSECRET-IMAGE-MARKER-BYTES-987654321".to_vec();
    let carol_up = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", conv_ab.id)))
        .bearer_auth(&carol.token)
        .body(valid_png.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(carol_up.status(), StatusCode::FORBIDDEN);

    // Alice legitimately uploads into conv_ab.
    let meta: AttachmentMeta = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", conv_ab.id)))
        .bearer_auth(&alice.token)
        .header("X-Filename", "secret.png")
        .body(valid_png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 4. Non-member Carol gets 403 trying to download Alice<->Bob's image; unauthenticated gets 401.
    let unauth_dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_dl.status(), StatusCode::UNAUTHORIZED);

    let carol_dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
        .bearer_auth(&carol.token)
        .send()
        .await
        .unwrap();
    assert_eq!(carol_dl.status(), StatusCode::FORBIDDEN);

    // 5. Bob cannot attach Alice's uploaded image; Alice cannot attach conv_ab image into conv_ac.
    let bob_hijack = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&bob.token)
        .json(&json!({ "conversation_id": conv_ab.id, "body": "", "attachment_id": meta.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_hijack.status(), StatusCode::FORBIDDEN);

    let cross_conv = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv_ac.id, "body": "", "attachment_id": meta.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_conv.status(), StatusCode::FORBIDDEN);

    // 5b. Unattached uploads are only downloadable by their uploader until linked to a message.
    let bob_unattached_dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_unattached_dl.status(), StatusCode::FORBIDDEN);

    let link_resp = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv_ab.id, "body": "secret image", "attachment_id": meta.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(link_resp.status(), StatusCode::CREATED);

    // 6. Corrupt attachment bytes in db-engine -> shadow read & audit detect drift and redact bytes.
    server
        .store
        .custom_db()
        .debug_delete_raw_key(format!("att_data:{}", meta.id))
        .await
        .unwrap();

    // Download still succeeds from PostgreSQL (authoritative) with exact bytes, while recording drift.
    let dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(dl.bytes().await.unwrap().as_ref(), valid_png.as_slice());

    let stats_text = server.stats_text().await;
    let audit_text = server.audit_text().await;
    for (label, text) in [("validation", &stats_text), ("audit", &audit_text)] {
        assert!(
            !text.contains("SECRET-IMAGE-MARKER-BYTES"),
            "{label} leaked raw attachment bytes"
        );
        assert!(
            text.contains("<redacted:"),
            "{label} should contain redacted attachment byte marker"
        );
    }
}

#[tokio::test]
async fn password_auth_enforces_argon2_hashing_hashed_sessions_and_anti_enumeration() {
    use messenger_server::crypto::hash_session_token;
    use sqlx::Row;

    let server = TestServer::start().await;

    // 1. Short or blank passwords are rejected with 400.
    for bad_pw in ["", "short", "1234567", "        ", "valid\0pass"] {
        let resp = server
            .client
            .post(server.url("/api/v1/users/register"))
            .json(&json!({ "username": "alice", "password": bad_pw }))
            .send()
            .await
            .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // 2. Register with a strong password.
    let secret_pw = "correct-horse-battery-staple-99";
    let alice = server.register_with_password("alice", secret_pw).await;
    assert!(alice.token.len() >= 43, "bearer token must have >=256-bit entropy");

    // 3. Raw PostgreSQL users.password_hash must store an Argon2id PHC hash, never plaintext.
    let row = sqlx::query("SELECT password_hash FROM users WHERE id = $1")
        .bind(alice.user.id)
        .fetch_one(server.store.postgres().pool())
        .await
        .unwrap();
    let stored_hash: Option<String> = row.get("password_hash");
    let stored_hash = stored_hash.expect("password_hash must be stored");
    assert!(stored_hash.starts_with("$argon2id$"));
    assert!(!stored_hash.contains(secret_pw));

    // Mirror in custom DB must store the exact same Argon2id hash.
    let custom_creds = server
        .store
        .custom_db()
        .get_user_credentials_by_username("alice".into())
        .await
        .unwrap()
        .expect("custom db creds");
    assert_eq!(custom_creds.password_hash.as_deref(), Some(stored_hash.as_str()));

    // 4. Raw PostgreSQL sessions.token must store SHA-256(raw_token), never the raw bearer token.
    let expected_hash = hash_session_token(&alice.token);
    let sess_tokens: Vec<String> = sqlx::query("SELECT token FROM sessions WHERE user_id = $1")
        .bind(alice.user.id)
        .fetch_all(server.store.postgres().pool())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get("token"))
        .collect();
    assert_eq!(sess_tokens, vec![expected_hash.clone()]);
    assert!(!sess_tokens.contains(&alice.token));

    // 5. Public endpoints (/users/me and /users) must NEVER expose password_hash.
    let me_text = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!me_text.contains("password_hash"));
    assert!(!me_text.contains("$argon2id$"));

    let users_text = server
        .client
        .get(server.url("/api/v1/users"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!users_text.contains("password_hash"));
    assert!(!users_text.contains("$argon2id$"));

    // 6. Wrong password and unknown user both return 401 with identical error message.
    let wrong_pw = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "alice", "password": "wrong-password-123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pw.status(), StatusCode::UNAUTHORIZED);
    let wrong_body: Value = wrong_pw.json().await.unwrap();

    let unknown_user = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "nonexistent_user", "password": "wrong-password-123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_user.status(), StatusCode::UNAUTHORIZED);
    let unknown_body: Value = unknown_user.json().await.unwrap();
    assert_eq!(wrong_body, unknown_body, "login errors must not enumerate users");

    // 7. Correct password logs in cleanly and full audit is 100% in sync.
    let relogin = server.login_with_password("alice", secret_pw).await;
    assert_eq!(relogin.user.id, alice.user.id);
    assert_ne!(relogin.token, alice.token);

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn encryption_at_rest_protects_messages_and_attachments_across_both_dbs_and_backfill() {
    use messenger_server::crypto::{
        DataCipher, ENCRYPTED_ATTACHMENT_MAGIC, ENCRYPTED_BODY_PREFIX,
    };
    use messenger_server::models::sha256_hex;
    use sqlx::Row;

    let base_db_url = base_database_url();
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
    let (admin_url, test_db_url) = derive_db_urls(&base_db_url, &db_name);

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .unwrap();
    admin_pool.close().await;
    let _db_guard = DbGuard { admin_url, db_name };

    let tempdir = tempfile::tempdir().unwrap();
    let custom_db_path = tempdir.path().join("encrypted_custom.db");
    let cipher = DataCipher::from_bytes([0x5A; 32]);
    let store = open_store(&test_db_url, &custom_db_path)
        .await
        .with_cipher(Some(cipher.clone()));
    store.migrate().await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = spawn_app(listener, store.clone(), Some(ADMIN_TOKEN.to_string()));
    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    // /health reports encryption_at_rest = true, tls = false.
    let health: Value = client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["encryption_at_rest"], true);
    assert_eq!(health["tls"], false);

    // Register Alice and Bob.
    let alice: AuthResponse = client
        .post(format!("{base_url}/api/v1/users/register"))
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob: AuthResponse = client
        .post(format!("{base_url}/api/v1/users/register"))
        .json(&json!({ "username": "bob", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let conv: Conversation = client
        .post(format!("{base_url}/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Upload an image with a recognizable marker and send an encrypted text+image message.
    let mut raw_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
    raw_png.extend_from_slice(b"SUPER-SECRET-PNG-BYTES-98765");
    let expected_sha = sha256_hex(&raw_png);

    let att_meta: messenger_server::models::AttachmentMeta = client
        .post(format!("{base_url}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "secret.png")
        .body(raw_png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(att_meta.sha256, expected_sha);
    assert_eq!(att_meta.byte_size, raw_png.len() as i64);

    let secret_body = "TOP-SECRET-MESSAGE-BODY-2026 🔐";
    let sent: Message = client
        .post(format!("{base_url}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": conv.id,
            "body": secret_body,
            "attachment_id": att_meta.id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sent.body, secret_body);

    // 1. Inspect raw PostgreSQL & db-engine rows: BOTH must hold identical ciphertext, NEVER plaintext!
    let pg_body: String = sqlx::query("SELECT body FROM messages WHERE id = $1")
        .bind(sent.id)
        .fetch_one(store.postgres().pool())
        .await
        .unwrap()
        .get("body");
    assert!(pg_body.starts_with(ENCRYPTED_BODY_PREFIX));
    assert!(!pg_body.contains(secret_body));

    let custom_raw_msg = store.custom_db().get_message(sent.id).await.unwrap().unwrap();
    assert_eq!(custom_raw_msg.body, pg_body);

    let pg_att_bytes: Vec<u8> = sqlx::query("SELECT data FROM attachments WHERE id = $1")
        .bind(att_meta.id)
        .fetch_one(store.postgres().pool())
        .await
        .unwrap()
        .get("data");
    assert!(pg_att_bytes.starts_with(ENCRYPTED_ATTACHMENT_MAGIC));
    assert!(!pg_att_bytes.starts_with(b"\x89PNG"));
    assert!(
        !pg_att_bytes
            .windows(b"SUPER-SECRET-PNG-BYTES".len())
            .any(|w| w == b"SUPER-SECRET-PNG-BYTES")
    );

    let custom_raw_att = store
        .custom_db()
        .get_attachment(att_meta.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(custom_raw_att.data, pg_att_bytes);

    // 2. Clients read exact decrypted message, conversation summary preview, and byte-exact PNG.
    let history: MessagesListResponse = client
        .get(format!("{base_url}/api/v1/conversations/{}/messages", conv.id))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].body, secret_body);

    let convs: ConversationsListResponse = client
        .get(format!("{base_url}/api/v1/conversations"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        convs.conversations[0]
            .last_message
            .as_ref()
            .unwrap()
            .body,
        secret_body
    );

    let dl = client
        .get(format!("{base_url}/api/v1/attachments/{}", att_meta.id))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers().get("x-content-sha256").unwrap().to_str().unwrap(),
        expected_sha
    );
    assert_eq!(dl.bytes().await.unwrap().as_ref(), raw_png.as_slice());

    // 3. Full audit reports 100% 1-to-1 encrypted parity (including decrypted SHA-256 check).
    let audit: AuditReport = client
        .post(format!("{base_url}/api/v1/storage/audit"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.messages_checked, 1);
    assert_eq!(audit.attachments_checked, 1);

    // 4. Wrong key and missing key both refuse to decrypt stored ciphertext.
    let wrong_key_store = store
        .clone()
        .with_cipher(Some(DataCipher::from_bytes([0xBB; 32])));
    assert!(wrong_key_store.get_message(sent.id).await.is_err());
    assert!(wrong_key_store.get_attachment(att_meta.id).await.is_err());

    let no_key_store = store.clone().with_cipher(None);
    assert!(no_key_store.get_message(sent.id).await.is_err());
    assert!(no_key_store.get_attachment(att_meta.id).await.is_err());

    // 5. Startup backfill into a brand new empty db-engine preserves encrypted parity 1-to-1.
    server_task.abort();
    store.shutdown().await;

    let backfill_custom_path = tempdir.path().join("backfilled_encrypted.db");
    let backfilled = open_store(&test_db_url, &backfill_custom_path)
        .await
        .with_cipher(Some(cipher));
    let summary = backfilled.backfill_custom_db_if_empty().await.unwrap();
    assert!(!summary.skipped);
    assert_eq!(summary.users, 2);
    assert_eq!(summary.messages, 1);
    assert_eq!(summary.attachments, 1);

    let audit_after = backfilled.run_full_audit().await.unwrap();
    assert!(
        audit_after.in_sync,
        "backfill discrepancies: {:?}",
        audit_after.discrepancies
    );
    assert_eq!(
        backfilled.get_message(sent.id).await.unwrap().unwrap().body,
        secret_body
    );
    assert_eq!(
        backfilled
            .get_attachment(att_meta.id)
            .await
            .unwrap()
            .unwrap()
            .data,
        raw_png
    );
    backfilled.shutdown().await;
}

#[tokio::test]
async fn native_tls_serves_https_hsts_and_wss_with_end_to_end_messaging() {
    use messenger_server::cli::client::ApiClient;
    use messenger_server::crypto::load_tls_server_config;
    use messenger_server::tls;

    // 1. Generate ephemeral CA + server certificate for 127.0.0.1 / localhost.
    let cert_dir = tempfile::tempdir().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_issuer)
        .unwrap();

    let ca_path = cert_dir.path().join("ca.pem");
    let cert_path = cert_dir.path().join("server.crt");
    let key_path = cert_dir.path().join("server.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

    // 2. Spin up isolated store + native TLS server.
    let base_db_url = base_database_url();
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
    let (admin_url, test_db_url) = derive_db_urls(&base_db_url, &db_name);
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .unwrap();
    admin_pool.close().await;
    let _db_guard = DbGuard { admin_url, db_name };

    let tempdir = tempfile::tempdir().unwrap();
    let store = open_store(&test_db_url, &tempdir.path().join("tls.db")).await;
    store.migrate().await.unwrap();

    let state = AppState::with_admin_token(store.clone(), Some(ADMIN_TOKEN.to_string()))
        .with_tls_enabled(true);
    let app = build_router(state);
    let tls_cfg = load_tls_server_config(&cert_path, &key_path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("https://{addr}");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = tls::serve_tls(listener, app, tls_cfg, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // 3. Verify HSTS header via reqwest configured with the test CA.
    let reqwest_ca = reqwest::Certificate::from_pem(ca_cert.pem().as_bytes()).unwrap();
    let https_client = reqwest::Client::builder()
        .add_root_certificate(reqwest_ca)
        .build()
        .unwrap();
    let resp = https_client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("strict-transport-security")
            .unwrap()
            .to_str()
            .unwrap(),
        "max-age=31536000; includeSubDomains"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tls"], true);

    // 4. Verify HTTPS REST + WSS real-time delivery via ApiClient::with_ca_cert.
    let api = ApiClient::with_ca_cert(&base_url, Some(&ca_path)).unwrap();
    let alice = api.register("alice", TEST_PASSWORD).await.unwrap();
    let bob = api.register("bob", TEST_PASSWORD).await.unwrap();

    let mut bob_ws = api.connect_ws(&bob.token).await.unwrap();
    let connected_frame = bob_ws.next().await.unwrap().unwrap();
    let connected: ServerWsMessage =
        serde_json::from_str(connected_frame.to_text().unwrap()).unwrap();
    assert!(matches!(connected, ServerWsMessage::Connected { .. }));

    let conv = api
        .create_direct_by_username(&alice.token, "bob")
        .await
        .unwrap();
    let sent = api
        .send_message(&alice.token, conv.id, "encrypted in transit!", None)
        .await
        .unwrap();
    assert_eq!(sent.body, "encrypted in transit!");

    let pushed_frame = bob_ws.next().await.unwrap().unwrap();
    let pushed: ServerWsMessage = serde_json::from_str(pushed_frame.to_text().unwrap()).unwrap();
    match pushed {
        ServerWsMessage::Message { message } => {
            assert_eq!(message.id, sent.id);
            assert_eq!(message.body, "encrypted in transit!");
        }
        other => panic!("expected Message frame over wss://, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    store.shutdown().await;
}

#[tokio::test]
async fn websocket_single_use_ticket_and_revocation() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    // Mint a single-use WS ticket.
    let ticket_resp = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    let ticket_body: Value = ticket_resp.json().await.unwrap();
    let ticket = ticket_body["ticket"].as_str().unwrap().to_string();
    assert!(ticket_body["expires_in_seconds"].as_u64().unwrap() > 0);

    // First use succeeds.
    let (mut ws, _) = connect_async(format!("{}?ticket={ticket}", server.ws_url))
        .await
        .expect("single-use ticket should connect");
    assert!(matches!(
        next_ws_frame(&mut ws).await,
        ServerWsMessage::Connected { .. }
    ));
    let _ = ws.close(None).await;

    // Replaying the same ticket is rejected with 401.
    let err = connect_async(format!("{}?ticket={ticket}", server.ws_url))
        .await
        .expect_err("replayed ticket must fail");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 on ticket replay, got {other:?}"),
    }

    // Mint a second ticket, log out the backing session, and verify the unused ticket fails.
    let ticket2: Value = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket2_str = ticket2["ticket"].as_str().unwrap();

    let logout = server
        .client
        .post(server.url("/api/v1/auth/logout"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let err = connect_async(format!("{}?ticket={ticket2_str}", server.ws_url))
        .await
        .expect_err("ticket for logged-out session must fail");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 after logout, got {other:?}"),
    }
}

#[tokio::test]
async fn plaintext_enc_prefix_message_does_not_poison_conversation() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let conv = server.direct_conversation(&alice.token, "bob").await;
    let poison_body = "enc:v1:malformed-not-base64!!!";
    let escape_body = "raw:v1:user-literal";

    let m1 = server
        .send_message(
            &alice.token,
            json!({ "conversation_id": conv.id, "body": poison_body }),
        )
        .await;
    let m2 = server
        .send_message(
            &alice.token,
            json!({ "conversation_id": conv.id, "body": escape_body }),
        )
        .await;
    assert_eq!(m1.body, poison_body);
    assert_eq!(m2.body, escape_body);

    // Bob can read history and conversation summaries without errors.
    let history: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", conv.id)))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bodies: Vec<&str> = history.messages.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies, vec![poison_body, escape_body]);

    let summaries: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        summaries.conversations[0]
            .last_message
            .as_ref()
            .unwrap()
            .body,
        escape_body
    );

    // Audit stays 100% in sync between Postgres and db-engine.
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn expired_session_is_rejected_with_401() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    // Insert an already-expired session directly into both stores.
    let raw_expired = crypto::generate_session_token();
    let expired_session = Session {
        token: crypto::hash_session_token(&raw_expired),
        user_id: alice.user.id,
        created_at: utc_now_micros() - time::Duration::days(31),
        expires_at: Some(utc_now_micros() - time::Duration::seconds(5)),
    };
    server.store.create_session(&expired_session).await.unwrap();

    let resp = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&raw_expired)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid session still works.
    let ok = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rate_limits_repeated_failures_with_429() {
    let server = TestServer::start().await;
    let _alice = server.register("alice").await;
    let _bob = server.register("bob").await;

    for i in 0..10 {
        let resp = server
            .client
            .post(server.url("/api/v1/auth/login"))
            .json(&json!({ "username": "alice", "password": "wrong-password-123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
    }

    // 11th attempt within the window is throttled with 429 Too Many Requests.
    let throttled = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // Another user is unaffected by alice's rate limit.
    let bob_login = server.login("bob").await;
    assert_eq!(bob_login.user.username, "bob");
}

#[tokio::test]
async fn attachment_download_sets_private_no_store_cache_control() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let _bob = server.register("bob").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;

    // Minimal valid 1x1 PNG header + body bytes (sniffed by PNG magic header).
    let png_bytes: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE,
    ];
    let upload = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", conv.id)))
        .bearer_auth(&alice.token)
        .header("content-type", "image/png")
        .header("x-filename", "pixel.png")
        .body(png_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);
    let meta: Value = upload.json().await.unwrap();
    let att_id = meta["id"].as_str().unwrap();

    let dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{att_id}")))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
}

#[tokio::test]
async fn login_overlong_password_returns_400_without_triggering_429_lockout() {
    let server = TestServer::start().await;
    let _alice = server.register("alice").await;

    let overlong_password = "a".repeat(129);
    // Exceed LOGIN_MAX_FAILURES_PER_WINDOW (10) with >128-byte passwords;
    // every request must fail fast with 400 and never record a rate-limit strike.
    for i in 0..12 {
        let resp = server
            .client
            .post(server.url("/api/v1/auth/login"))
            .json(&json!({ "username": "alice", "password": overlong_password }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "overlong password attempt {i} must return 400, not 401/429"
        );
    }

    // Legitimate login for alice still succeeds immediately (no 429 lockout).
    let auth = server.login("alice").await;
    assert_eq!(auth.user.username, "alice");
}

#[tokio::test]
async fn ws_ticket_per_user_quota_does_not_evict_other_users_tickets() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    // Mint a ticket for bob first.
    let bob_resp = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let bob_body: Value = bob_resp.json().await.unwrap();
    let bob_ticket = bob_body["ticket"].as_str().unwrap().to_string();

    // Alice mints 20 tickets (> per-user quota of 16).
    let mut alice_tickets = Vec::with_capacity(20);
    for i in 0..20 {
        let resp = server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "alice ticket {i}");
        let body: Value = resp.json().await.unwrap();
        alice_tickets.push(body["ticket"].as_str().unwrap().to_string());
    }

    // Alice's oldest ticket was evicted by her own 16-ticket cap.
    let err = connect_async(format!("{}?ticket={}", server.ws_url, alice_tickets[0]))
        .await
        .expect_err("alice's evicted oldest ticket must be rejected");
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 for evicted ticket, got {other:?}"),
    }

    // Alice's newest ticket still connects cleanly.
    let (mut alice_ws, _) = connect_async(format!(
        "{}?ticket={}",
        server.ws_url,
        alice_tickets.last().unwrap()
    ))
    .await
    .expect("alice's newest ticket must succeed");
    assert!(matches!(
        next_ws_frame(&mut alice_ws).await,
        ServerWsMessage::Connected { .. }
    ));
    let _ = alice_ws.close(None).await;

    // Bob's earlier ticket was NOT evicted by alice's ticket churn.
    let (mut bob_ws, _) = connect_async(format!("{}?ticket={bob_ticket}", server.ws_url))
        .await
        .expect("bob's ticket must remain valid after alice mints >16 tickets");
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Connected { user } => assert_eq!(user.id, bob.user.id),
        other => panic!("expected Connected frame for bob, got {other:?}"),
    }
    let _ = bob_ws.close(None).await;
}

#[tokio::test]
async fn migrate_purges_pre_v4_custom_db_sessions_and_keeps_audit_in_sync() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, User, utc_now_micros};

    let base_db_url = base_database_url();
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
    let (admin_url, test_db_url) = derive_db_urls(&base_db_url, &db_name);

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect to postgres admin db");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated test db");
    admin_pool.close().await;
    let _db_guard = DbGuard { admin_url, db_name };

    let tempdir = tempfile::tempdir().expect("tempdir for custom db");
    let custom_db_path = tempdir.path().join("pre_v4_custom.db");

    let store = open_store(&test_db_url, &custom_db_path).await;

    // Seed pre-v4 unhashed legacy sessions directly in db-engine before migrate().
    let now = utc_now_micros();
    store
        .custom_db()
        .put_session(Session {
            token: "legacy-raw-token-no-expiry".into(),
            user_id: Uuid::new_v4(),
            created_at: now - time::Duration::days(10),
            expires_at: None,
        })
        .await
        .unwrap();
    store
        .custom_db()
        .put_session(Session {
            token: "legacy-raw-token-with-expiry".into(),
            user_id: Uuid::new_v4(),
            created_at: now - time::Duration::days(1),
            expires_at: Some(now + time::Duration::days(29)),
        })
        .await
        .unwrap();
    assert_eq!(store.custom_db().list_sessions().await.unwrap().len(), 2);

    // Running MirroredStore::migrate() applies SQL migration 0004 and purges legacy
    // sessions from db-engine so both stores stay in sync.
    store.migrate().await.unwrap();

    assert!(store.custom_db().list_sessions().await.unwrap().is_empty());
    assert!(store.postgres().list_sessions().await.unwrap().is_empty());
    let audit_after_migrate = store.run_full_audit().await.unwrap();
    assert!(
        audit_after_migrate.in_sync,
        "audit must be in sync after v4 migration: {:?}",
        audit_after_migrate.discrepancies
    );

    // Subsequent migrate()/purge calls are idempotent and keep post-v4 sessions intact.
    let user = User {
        id: Uuid::new_v4(),
        username: "post_v4_user".into(),
        created_at: utc_now_micros(),
    };
    store.create_user(&user).await.unwrap();
    let post_v4_session = Session {
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: user.id,
        created_at: utc_now_micros(),
        expires_at: Some(utc_now_micros() + time::Duration::days(30)),
    };
    store.create_session(&post_v4_session).await.unwrap();

    assert_eq!(
        store
            .custom_db()
            .purge_sessions_for_migration_v4()
            .await
            .unwrap(),
        0
    );
    store.migrate().await.unwrap();

    assert_eq!(store.custom_db().list_sessions().await.unwrap().len(), 1);
    assert_eq!(store.postgres().list_sessions().await.unwrap().len(), 1);
    let audit_after_rerun = store.run_full_audit().await.unwrap();
    assert!(
        audit_after_rerun.in_sync,
        "audit must remain in sync after idempotent re-migration: {:?}",
        audit_after_rerun.discrepancies
    );

    store.shutdown().await;
}

#[tokio::test]
async fn group_chat_lifecycle_ws_fanout_images_read_cursors_and_audit() {
    use messenger_server::models::{AttachmentMeta, ConversationKind, sha256_hex};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;
    let dave = server.register("dave").await;

    let mut alice_ws1 = server.connect_ws(&alice.token).await;
    let mut alice_ws2 = server.connect_ws(&alice.token).await;
    let mut bob_ws = server.connect_ws(&bob.token).await;
    let mut charlie_ws = server.connect_ws(&charlie.token).await;
    let mut dave_ws = server.connect_ws(&dave.token).await;

    // 1. Alice creates a group mixing member_ids and member_usernames.
    let create_resp = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "  Core Team  ",
            "member_ids": [bob.user.id],
            "member_usernames": ["charlie"]
        }))
        .send()
        .await
        .expect("create group");
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let group: Conversation = create_resp.json().await.expect("group json");
    assert_eq!(group.kind, ConversationKind::Group);
    assert_eq!(group.direct_key, None);
    assert_eq!(group.name.as_deref(), Some("Core Team"));
    assert_eq!(group.creator_id, Some(alice.user.id));
    let mut expected_members = vec![alice.user.id, bob.user.id, charlie.user.id];
    expected_members.sort();
    assert_eq!(group.members, expected_members);

    // Every member (including both of Alice's sessions) receives ConversationUpdated; Dave does not.
    for (ws, label) in [
        (&mut alice_ws1, "alice1"),
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut charlie_ws, "charlie"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationUpdated { conversation } => {
                assert_eq!(conversation, group, "ConversationUpdated for {label}");
            }
            other => panic!("expected ConversationUpdated for {label}, got {other:?}"),
        }
    }
    assert_no_ws_frame(&mut dave_ws, "dave on group create").await;

    // 2. Reject recipient_id on group messages (HTTP and WS).
    let bad_http = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "recipient_id": bob.user.id,
            "body": "should fail"
        }))
        .send()
        .await
        .expect("bad group send");
    assert_eq!(bad_http.status(), StatusCode::BAD_REQUEST);

    // 3. Alice sends a group text message over WS -> fan-out to bob, charlie, and alice's 2nd tab.
    let ws_send = json!({
        "type": "send_message",
        "client_msg_id": "grp-msg-1",
        "conversation_id": group.id,
        "body": "Hello group!"
    });
    alice_ws1
        .send(WsMsg::Text(ws_send.to_string().into()))
        .await
        .expect("ws send");

    let msg1 = match next_ws_frame(&mut alice_ws1).await {
        ServerWsMessage::MessageAck {
            client_msg_id,
            message,
        } => {
            assert_eq!(client_msg_id.as_deref(), Some("grp-msg-1"));
            assert_eq!(message.recipient_id, None);
            assert_eq!(message.delivered_at, None);
            assert_eq!(message.body, "Hello group!");
            message
        }
        other => panic!("expected MessageAck on alice_ws1, got {other:?}"),
    };
    // No Delivered frame for group messages.
    assert_no_ws_frame(&mut alice_ws1, "alice_ws1 no Delivered receipt").await;

    for (ws, label) in [
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut charlie_ws, "charlie"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::Message { message } => {
                assert_eq!(message, msg1, "Message fan-out for {label}");
            }
            other => panic!("expected Message for {label}, got {other:?}"),
        }
    }
    assert_no_ws_frame(&mut dave_ws, "dave on group message").await;

    // 4. Bob uploads a lossless PNG image and sends it to the group.
    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend((0u8..=255).cycle().take(512));
    let expected_sha = sha256_hex(&png_bytes);

    let upload_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", group.id)))
        .bearer_auth(&bob.token)
        .header("x-filename", "diagram.png")
        .body(png_bytes.clone())
        .send()
        .await
        .expect("upload group image");
    assert_eq!(upload_resp.status(), StatusCode::CREATED);
    let att_meta: AttachmentMeta = upload_resp.json().await.expect("attachment meta");
    assert_eq!(att_meta.sha256, expected_sha);

    let msg2 = server
        .send_message(
            &bob.token,
            json!({
                "conversation_id": group.id,
                "body": "Architecture diagram",
                "attachment_id": att_meta.id
            }),
        )
        .await;
    assert_eq!(msg2.seq, 2);
    assert_eq!(msg2.recipient_id, None);
    assert_eq!(msg2.delivered_at, None);
    assert_eq!(msg2.attachment.as_ref(), Some(&att_meta));

    for (ws, label) in [
        (&mut alice_ws1, "alice1"),
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut charlie_ws, "charlie"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::Message { message } => {
                assert_eq!(message.id, msg2.id, "image Message for {label}");
                assert_eq!(message.attachment.as_ref(), Some(&att_meta));
            }
            other => panic!("expected image Message for {label}, got {other:?}"),
        }
    }

    // Charlie downloads the lossless group image and verifies exact bytes & SHA-256 header.
    let dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", att_meta.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .expect("download group image");
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers()
            .get("x-content-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(expected_sha.as_str())
    );
    let downloaded = dl.bytes().await.expect("image bytes");
    assert_eq!(downloaded.as_ref(), png_bytes.as_slice());

    // 5. Unread counts & private read cursors across 3 members.
    let get_summaries = |token: String| {
        let client = server.client.clone();
        let url = server.url("/api/v1/conversations");
        async move {
            let resp = client.get(url).bearer_auth(&token).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<ConversationsListResponse>().await.unwrap()
        }
    };

    let alice_list = get_summaries(alice.token.clone()).await;
    assert_eq!(alice_list.conversations[0].unread_count, 1); // msg2 from bob
    let bob_list = get_summaries(bob.token.clone()).await;
    assert_eq!(bob_list.conversations[0].unread_count, 1); // msg1 from alice
    let charlie_list = get_summaries(charlie.token.clone()).await;
    assert_eq!(charlie_list.conversations[0].unread_count, 2); // msg1 + msg2

    let mark_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/read", group.id)))
        .bearer_auth(&charlie.token)
        .json(&json!({ "seq": 2 }))
        .send()
        .await
        .expect("mark read");
    assert_eq!(mark_resp.status(), StatusCode::OK);

    match next_ws_frame(&mut charlie_ws).await {
        ServerWsMessage::ReadUpdated {
            conversation_id,
            user_id,
            last_read_seq,
        } => {
            assert_eq!(conversation_id, group.id);
            assert_eq!(user_id, charlie.user.id);
            assert_eq!(last_read_seq, 2);
        }
        other => panic!("expected ReadUpdated for charlie, got {other:?}"),
    }
    assert_no_ws_frame(&mut alice_ws1, "alice does not see charlie ReadUpdated").await;
    assert_no_ws_frame(&mut bob_ws, "bob does not see charlie ReadUpdated").await;

    assert_eq!(
        get_summaries(charlie.token.clone()).await.conversations[0].unread_count,
        0
    );
    assert_eq!(
        get_summaries(alice.token.clone()).await.conversations[0].unread_count,
        1
    );

    // 6. Owner (Alice) renames the group -> ConversationUpdated to all current members.
    let rename_resp = server
        .client
        .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({ "name": "Platform Core" }))
        .send()
        .await
        .expect("rename group");
    assert_eq!(rename_resp.status(), StatusCode::OK);
    let renamed: Conversation = rename_resp.json().await.expect("renamed json");
    assert_eq!(renamed.name.as_deref(), Some("Platform Core"));

    for (ws, label) in [
        (&mut alice_ws1, "alice1"),
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut charlie_ws, "charlie"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationUpdated { conversation } => {
                assert_eq!(conversation.name.as_deref(), Some("Platform Core"));
            }
            other => panic!("expected rename ConversationUpdated for {label}, got {other:?}"),
        }
    }

    // 7. Owner (Alice) adds Dave -> ConversationUpdated to all 4 members; Dave sees 2 unreads.
    let add_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({ "username": "dave" }))
        .send()
        .await
        .expect("add dave");
    assert_eq!(add_resp.status(), StatusCode::OK);
    let with_dave: Conversation = add_resp.json().await.expect("with_dave json");
    assert_eq!(with_dave.members.len(), 4);
    assert!(with_dave.members.contains(&dave.user.id));

    for (ws, label) in [
        (&mut alice_ws1, "alice1"),
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut charlie_ws, "charlie"),
        (&mut dave_ws, "dave"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationUpdated { conversation } => {
                assert_eq!(conversation.members, with_dave.members, "add dave for {label}");
            }
            other => panic!("expected add ConversationUpdated for {label}, got {other:?}"),
        }
    }
    let dave_list = get_summaries(dave.token.clone()).await;
    assert_eq!(dave_list.conversations.len(), 1);
    // Groups default to share_history_with_new_members = false, so Dave sees no pre-join history.
    assert_eq!(dave_list.conversations[0].unread_count, 0);
    assert_eq!(dave_list.conversations[0].last_message, None);

    // 8. Owner (Alice) removes Charlie -> remaining members get ConversationUpdated,
    // Charlie receives ONLY ConversationRemoved (no updated member list leaked).
    let kick_resp = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            group.id, charlie.user.id
        )))
        .bearer_auth(&alice.token)
        .send()
        .await
        .expect("kick charlie");
    assert_eq!(kick_resp.status(), StatusCode::OK);
    let without_charlie: Conversation = kick_resp.json().await.expect("without_charlie json");
    assert_eq!(without_charlie.members.len(), 3);
    assert!(!without_charlie.members.contains(&charlie.user.id));

    for (ws, label) in [
        (&mut alice_ws1, "alice1"),
        (&mut alice_ws2, "alice2"),
        (&mut bob_ws, "bob"),
        (&mut dave_ws, "dave"),
    ] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationUpdated { conversation } => {
                assert_eq!(conversation.members, without_charlie.members, "kick for {label}");
            }
            other => panic!("expected kick ConversationUpdated for {label}, got {other:?}"),
        }
    }
    match next_ws_frame(&mut charlie_ws).await {
        ServerWsMessage::ConversationRemoved { conversation_id } => {
            assert_eq!(conversation_id, group.id);
        }
        other => panic!("expected ConversationRemoved for charlie, got {other:?}"),
    }
    assert_no_ws_frame(&mut charlie_ws, "charlie gets no extra frames after kick").await;

    // 9. Owner (Alice) self-leaves -> ownership automatically transfers to min(bob.id, dave.id).
    let leave_resp = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            group.id, alice.user.id
        )))
        .bearer_auth(&alice.token)
        .send()
        .await
        .expect("alice leaves");
    assert_eq!(leave_resp.status(), StatusCode::OK);
    let after_leave: Conversation = leave_resp.json().await.expect("after_leave json");
    let expected_new_owner = bob.user.id.min(dave.user.id);
    assert_eq!(after_leave.creator_id, Some(expected_new_owner));
    assert_eq!(after_leave.members.len(), 2);
    assert!(!after_leave.members.contains(&alice.user.id));

    for (ws, label) in [(&mut bob_ws, "bob"), (&mut dave_ws, "dave")] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationUpdated { conversation } => {
                assert_eq!(conversation.creator_id, Some(expected_new_owner));
                assert_eq!(conversation.members, after_leave.members, "owner leave for {label}");
            }
            other => panic!("expected leave ConversationUpdated for {label}, got {other:?}"),
        }
    }
    for (ws, label) in [(&mut alice_ws1, "alice1"), (&mut alice_ws2, "alice2")] {
        match next_ws_frame(ws).await {
            ServerWsMessage::ConversationRemoved { conversation_id } => {
                assert_eq!(conversation_id, group.id, "owner leave for {label}");
            }
            other => panic!("expected ConversationRemoved for {label}, got {other:?}"),
        }
    }

    // Promoted new owner can now rename the group!
    let new_owner_token = if expected_new_owner == bob.user.id {
        &bob.token
    } else {
        &dave.token
    };
    let rename2 = server
        .client
        .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
        .bearer_auth(new_owner_token)
        .json(&json!({ "name": "Handed Off Group" }))
        .send()
        .await
        .expect("new owner rename");
    assert_eq!(rename2.status(), StatusCode::OK);
    let renamed2: Conversation = rename2.json().await.expect("renamed2 json");
    assert_eq!(renamed2.name.as_deref(), Some("Handed Off Group"));

    // 10. Full 1-to-1 mirrored storage audit & zero telemetry discrepancies.
    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must be 100% in sync after full group lifecycle: {:?}",
        audit.discrepancies
    );
    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "no write errors: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "no read mismatches: {stats:?}");
    assert_eq!(stats.read_errors, 0, "no read errors: {stats:?}");
}

#[tokio::test]
async fn group_chat_strict_authorization_and_validation() {
    use messenger_server::models::AttachmentMeta;

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;
    let eve = server.register("eve").await;

    // Create group with alice (owner), bob, charlie.
    let create_resp = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Authz Squad",
            "member_ids": [bob.user.id, charlie.user.id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let group: Conversation = create_resp.json().await.unwrap();

    // Upload an image while charlie is still a member.
    let png_bytes = b"\x89PNG\r\n\x1a\n12345678".to_vec();
    let att: AttachmentMeta = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", group.id)))
        .bearer_auth(&alice.token)
        .body(png_bytes.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _ = server
        .send_message(
            &alice.token,
            json!({ "conversation_id": group.id, "body": "secret", "attachment_id": att.id }),
        )
        .await;

    // Helper asserting an unauthorized user gets 403 across every group endpoint.
    let assert_all_403 = |token: String, conv_id: Uuid, att_id: Uuid, target_id: Uuid| {
        let client = server.client.clone();
        let base = server.base_url.clone();
        let png = png_bytes.clone();
        async move {
            // Send message
            let r = client
                .post(format!("{base}/api/v1/messages"))
                .bearer_auth(&token)
                .json(&json!({ "conversation_id": conv_id, "body": "nope" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "send message");
            // History
            let r = client
                .get(format!("{base}/api/v1/conversations/{conv_id}/messages"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "history");
            // Read cursor
            let r = client
                .post(format!("{base}/api/v1/conversations/{conv_id}/read"))
                .bearer_auth(&token)
                .json(&json!({ "seq": 1 }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "read cursor");
            // Image upload
            let r = client
                .post(format!("{base}/api/v1/conversations/{conv_id}/images"))
                .bearer_auth(&token)
                .body(png)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "image upload");
            // Image download
            let r = client
                .get(format!("{base}/api/v1/attachments/{att_id}"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "image download");
            // Rename
            let r = client
                .patch(format!("{base}/api/v1/conversations/{conv_id}"))
                .bearer_auth(&token)
                .json(&json!({ "name": "Hijacked" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "rename");
            // Add member
            let r = client
                .post(format!("{base}/api/v1/conversations/{conv_id}/members"))
                .bearer_auth(&token)
                .json(&json!({ "user_id": target_id }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "add member");
            // Remove member
            let r = client
                .delete(format!(
                    "{base}/api/v1/conversations/{conv_id}/members/{target_id}"
                ))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "remove member");
        }
    };

    // 1. Non-member Eve gets 403 everywhere.
    assert_all_403(eve.token.clone(), group.id, att.id, bob.user.id).await;

    // 2. Non-owner member Bob gets 403 on rename, add member, and kick Charlie.
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
            .bearer_auth(&bob.token)
            .json(&json!({ "name": "Bob's Group" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
            .bearer_auth(&bob.token)
            .json(&json!({ "user_id": eve.user.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .delete(server.url(&format!(
                "/api/v1/conversations/{}/members/{}",
                group.id, charlie.user.id
            )))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Kick Charlie -> removed member Charlie immediately gets 403 everywhere (even on old attachment!).
    let kick = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            group.id, charlie.user.id
        )))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(kick.status(), StatusCode::OK);
    assert_all_403(charlie.token.clone(), group.id, att.id, bob.user.id).await;

    // Removed member also gets WS Error("forbidden") when trying to send over WS.
    let mut charlie_ws = server.connect_ws(&charlie.token).await;
    charlie_ws
        .send(WsMsg::Text(
            json!({
                "type": "send_message",
                "client_msg_id": "kicked-1",
                "conversation_id": group.id,
                "body": "let me in"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    match next_ws_frame(&mut charlie_ws).await {
        ServerWsMessage::Error {
            client_msg_id,
            code,
            ..
        } => {
            assert_eq!(client_msg_id.as_deref(), Some("kicked-1"));
            assert_eq!(code, "forbidden");
        }
        other => panic!("expected WS forbidden error for kicked charlie, got {other:?}"),
    }

    // 4. Validation checks: alone -> 400, unknown user -> 404, bad name -> 400, removing non-member -> 404.
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Solo", "member_ids": [alice.user.id] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Ghost", "member_ids": [Uuid::new_v4()] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Bad\u{202E}Name", "member_ids": [bob.user.id] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .client
            .delete(server.url(&format!(
                "/api/v1/conversations/{}/members/{}",
                group.id, eve.user.id
            )))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // 5. Direct conversations reject group-only operations (400 BadRequest).
    let dm = server.direct_conversation(&alice.token, "bob").await;
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", dm.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Nope" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", dm.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "user_id": eve.user.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .client
            .delete(server.url(&format!(
                "/api/v1/conversations/{}/members/{}",
                dm.id, bob.user.id
            )))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 6. Enforce MAX_GROUP_MEMBERS (64) limit on create & add.
    let mut bulk_users = Vec::with_capacity(64);
    for i in 0..64 {
        let user = messenger_server::models::User {
            id: Uuid::new_v4(),
            username: format!("bulk_u{i:02}"),
            created_at: messenger_server::models::utc_now_micros(),
        };
        server.store.create_user(&user).await.unwrap();
        bulk_users.push(user.id);
    }
    // 64 others + alice = 65 -> rejected with 400.
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Too Big", "member_ids": bulk_users }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    // 63 others + alice = 64 -> succeeds (201), then adding the 65th member fails (400).
    let full_resp = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({ "name": "Full 64", "member_ids": &bulk_users[..63] }))
        .send()
        .await
        .unwrap();
    assert_eq!(full_resp.status(), StatusCode::CREATED);
    let full_group: Conversation = full_resp.json().await.unwrap();
    assert_eq!(full_group.members.len(), 64);
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", full_group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "user_id": bulk_users[63] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must stay in sync after authz/validation tests: {:?}",
        audit.discrepancies
    );
}

#[tokio::test]
async fn group_chat_encryption_at_rest_and_startup_backfill_parity() {
    use messenger_server::crypto::{
        DataCipher, ENCRYPTED_ATTACHMENT_MAGIC, ENCRYPTED_BODY_PREFIX,
    };
    use messenger_server::models::AttachmentMeta;

    let base_db_url = base_database_url();
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());
    let (admin_url, test_db_url) = derive_db_urls(&base_db_url, &db_name);

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect to postgres admin db");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated test db");
    admin_pool.close().await;
    let _db_guard = DbGuard { admin_url, db_name };

    let tempdir = tempfile::tempdir().expect("tempdir");
    let custom_db_path = tempdir.path().join("encrypted_groups.db");
    let cipher = DataCipher::from_bytes([0x6B; 32]);

    let store = open_store(&test_db_url, &custom_db_path)
        .await
        .with_cipher(Some(cipher.clone()));
    store.migrate().await.expect("run migrations");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let server_task = spawn_app(listener, store.clone(), Some(ADMIN_TOKEN.into()));
    let client = reqwest::Client::new();
    let base_url = format!("http://{addr}");

    let register = |username: &str| {
        let client = client.clone();
        let url = format!("{base_url}/api/v1/users/register");
        let username = username.to_string();
        async move {
            let resp = client
                .post(url)
                .json(&json!({ "username": username, "password": TEST_PASSWORD }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            resp.json::<AuthResponse>().await.unwrap()
        }
    };

    let alice = register("alice").await;
    let bob = register("bob").await;
    let charlie = register("charlie").await;

    // Create encrypted group, send text + PNG attachment, mark read, rename, remove member.
    let group: Conversation = client
        .post(format!("{base_url}/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Encrypted Ops",
            "member_ids": [bob.user.id, charlie.user.id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let secret_text = "TOP-SECRET-GROUP-LAUNCH-CODE-987654";
    let mut secret_png = b"\x89PNG\r\n\x1a\n".to_vec();
    secret_png.extend_from_slice(b"SECRET-GROUP-PNG-MARKER-BYTES");

    let att: AttachmentMeta = client
        .post(format!("{base_url}/api/v1/conversations/{}/images", group.id))
        .bearer_auth(&alice.token)
        .body(secret_png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg: Message = client
        .post(format!("{base_url}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": secret_text,
            "attachment_id": att.id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg.body, secret_text);

    // Mark Bob read up to seq 1, rename group, remove Charlie.
    assert_eq!(
        client
            .post(format!("{base_url}/api/v1/conversations/{}/read", group.id))
            .bearer_auth(&bob.token)
            .json(&json!({ "seq": 1 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .patch(format!("{base_url}/api/v1/conversations/{}", group.id))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Encrypted Ops v2" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .delete(format!(
                "{base_url}/api/v1/conversations/{}/members/{}",
                group.id, charlie.user.id
            ))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Verify ciphertext at rest in PostgreSQL.
    let raw_body: String = sqlx::query_scalar("SELECT body FROM messages WHERE id = $1")
        .bind(msg.id)
        .fetch_one(store.postgres().pool())
        .await
        .unwrap();
    assert!(raw_body.starts_with(ENCRYPTED_BODY_PREFIX));
    assert!(!raw_body.contains(secret_text));

    let raw_att_bytes: Vec<u8> = sqlx::query_scalar("SELECT data FROM attachments WHERE id = $1")
        .bind(att.id)
        .fetch_one(store.postgres().pool())
        .await
        .unwrap();
    assert!(raw_att_bytes.starts_with(ENCRYPTED_ATTACHMENT_MAGIC));
    assert_ne!(raw_att_bytes, secret_png);

    // Verify plaintext never appears in db-engine file on disk.
    let raw_db_file = std::fs::read(&custom_db_path).expect("read db-engine file");
    assert!(
        !raw_db_file
            .windows(secret_text.len())
            .any(|w| w == secret_text.as_bytes()),
        "group message plaintext must never appear in db-engine file"
    );

    // Full audit before backfill.
    let audit1 = store.run_full_audit().await.unwrap();
    assert!(
        audit1.in_sync,
        "encrypted group audit must be in sync: {:?}",
        audit1.discrepancies
    );

    server_task.abort();
    store.shutdown().await;

    // Startup backfill into a fresh empty db-engine file must reproduce 100% parity.
    let fresh_db_path = tempdir.path().join("backfilled_groups.db");
    let backfilled = open_store(&test_db_url, &fresh_db_path)
        .await
        .with_cipher(Some(cipher));
    let summary = backfilled.backfill_custom_db_if_empty().await.unwrap();
    assert!(!summary.skipped);
    assert_eq!(summary.conversations, 1);
    assert_eq!(summary.messages, 1);
    assert_eq!(summary.attachments, 1);

    let audit2 = backfilled.run_full_audit().await.unwrap();
    assert!(
        audit2.in_sync,
        "audit after startup backfill must be 100% in sync: {:?}",
        audit2.discrepancies
    );

    let conv = backfilled.get_conversation(group.id).await.unwrap().unwrap();
    assert_eq!(conv.name.as_deref(), Some("Encrypted Ops v2"));
    assert_eq!(conv.creator_id, Some(alice.user.id));
    assert_eq!(conv.members.len(), 2);

    let fetched_msg = backfilled.get_message(msg.id).await.unwrap().unwrap();
    assert_eq!(fetched_msg.body, secret_text);
    let fetched_att = backfilled.get_attachment(att.id).await.unwrap().unwrap();
    assert_eq!(fetched_att.data, secret_png);

    let bob_summaries = backfilled
        .list_user_conversation_summaries(bob.user.id)
        .await
        .unwrap();
    assert_eq!(bob_summaries.len(), 1);
    assert_eq!(bob_summaries[0].last_read_seq, 1);
    assert_eq!(bob_summaries[0].unread_count, 0);
    assert_eq!(
        bob_summaries[0].last_message.as_ref().map(|m| m.body.as_str()),
        Some(secret_text)
    );

    let stats = backfilled.validation_stats();
    assert_eq!(stats.read_mismatches, 0, "no shadow read mismatches: {stats:?}");
    assert_eq!(stats.read_errors, 0, "no shadow read errors: {stats:?}");

    backfilled.shutdown().await;
}

#[tokio::test]
async fn group_chat_concurrent_owner_leave_toctou_and_last_member_clears_creator() {
    use messenger_server::storage::{NewMessage, StorageError};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;
    let dave = server.register("dave").await;

    // 1. Direct storage-layer verification: after owner leaves, every privileged
    // mutation and send by the departed ex-owner MUST fail with StorageError::Forbidden
    // inside the FOR UPDATE transaction (no route pre-check required).
    let group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "TOCTOU Core",
            "member_ids": [bob.user.id, charlie.user.id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let after_leave = server
        .store
        .remove_conversation_member(group.id, alice.user.id, alice.user.id)
        .await
        .unwrap()
        .unwrap();
    let promoted_owner = after_leave.creator_id.expect("remaining member promoted");
    assert_ne!(promoted_owner, alice.user.id);
    assert!(!after_leave.members.contains(&alice.user.id));

    assert!(matches!(
        server
            .store
            .rename_conversation(group.id, alice.user.id, "Hijacked")
            .await,
        Err(StorageError::Forbidden(_))
    ));
    assert!(matches!(
        server
            .store
            .add_conversation_member(group.id, alice.user.id, dave.user.id)
            .await,
        Err(StorageError::Forbidden(_))
    ));
    assert!(matches!(
        server
            .store
            .remove_conversation_member(group.id, alice.user.id, bob.user.id)
            .await,
        Err(StorageError::Forbidden(_))
    ));
    assert!(matches!(
        server
            .store
            .create_message(&NewMessage {
                id: Uuid::new_v4(),
                conversation_id: group.id,
                sender_id: alice.user.id,
                recipient_id: None,
                content_type: "text/plain".into(),
                body: "post-leave bypass".into(),
                attachment_id: None,
                created_at: messenger_server::models::utc_now_micros(),
            })
            .await,
        Err(StorageError::Forbidden(_))
    ));

    // 2. Concurrent HTTP + storage owner-leave vs rename/add/kick/send races across multiple rounds.
    for round in 0..8 {
        let g: Conversation = server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({
                "name": format!("Race Round {round}"),
                "member_ids": [bob.user.id, charlie.user.id]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let (leave_res, rename_res, add_res, kick_res, send_res) = tokio::join!(
            server
                .client
                .delete(server.url(&format!(
                    "/api/v1/conversations/{}/members/{}",
                    g.id, alice.user.id
                )))
                .bearer_auth(&alice.token)
                .send(),
            server
                .client
                .patch(server.url(&format!("/api/v1/conversations/{}", g.id)))
                .bearer_auth(&alice.token)
                .json(&json!({ "name": format!("Renamed {round}") }))
                .send(),
            server
                .client
                .post(server.url(&format!("/api/v1/conversations/{}/members", g.id)))
                .bearer_auth(&alice.token)
                .json(&json!({ "user_id": dave.user.id }))
                .send(),
            server
                .client
                .delete(server.url(&format!(
                    "/api/v1/conversations/{}/members/{}",
                    g.id, bob.user.id
                )))
                .bearer_auth(&alice.token)
                .send(),
            server
                .client
                .post(server.url("/api/v1/messages"))
                .bearer_auth(&alice.token)
                .json(&json!({
                    "conversation_id": g.id,
                    "body": format!("race msg {round}")
                }))
                .send(),
        );

        let leave_resp = leave_res.unwrap();
        assert_eq!(leave_resp.status(), StatusCode::OK);
        for resp in [
            rename_res.unwrap(),
            add_res.unwrap(),
            kick_res.unwrap(),
            send_res.unwrap(),
        ] {
            assert!(
                matches!(
                    resp.status(),
                    StatusCode::OK | StatusCode::CREATED | StatusCode::FORBIDDEN
                ),
                "unexpected status during concurrent owner-leave race: {}",
                resp.status()
            );
        }

        // Regardless of interleaving, alice is gone and the current owner is a current member.
        let final_pg = server.store.postgres().get_conversation(g.id).await.unwrap().unwrap();
        let final_custom = server.store.custom_db().get_conversation(g.id).await.unwrap().unwrap();
        assert_eq!(final_pg, final_custom, "PG and db-engine must match after race round {round}");
        assert!(!final_pg.members.contains(&alice.user.id));
        let owner = final_pg.creator_id.expect("non-empty group must have owner");
        assert!(
            final_pg.members.contains(&owner),
            "creator_id {owner} must be a current member of {:?}",
            final_pg.members
        );
    }

    // 3. Last member leaving clears creator_id to None in both PostgreSQL and db-engine.
    let solo_exit: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Closing Soon",
            "member_ids": [bob.user.id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let after_alice_left: Conversation = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            solo_exit.id, alice.user.id
        )))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_alice_left.members, vec![bob.user.id]);
    assert_eq!(after_alice_left.creator_id, Some(bob.user.id));

    let after_bob_left: Conversation = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            solo_exit.id, bob.user.id
        )))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(after_bob_left.members.is_empty());
    assert_eq!(after_bob_left.creator_id, None);

    let pg_empty = server
        .store
        .postgres()
        .get_conversation(solo_exit.id)
        .await
        .unwrap()
        .unwrap();
    let custom_empty = server
        .store
        .custom_db()
        .get_conversation(solo_exit.id)
        .await
        .unwrap()
        .unwrap();
    assert!(pg_empty.members.is_empty());
    assert_eq!(pg_empty.creator_id, None);
    assert_eq!(pg_empty, custom_empty);

    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must be 100% IN SYNC after TOCTOU & last-member-leave tests: {:?}",
        audit.discrepancies
    );
}

#[tokio::test]
async fn group_chat_concurrent_membership_churn_audit_parity() {
    use messenger_server::storage::{MirrorMode, NewMessage};

    let server = TestServer::start().await;
    let owner = server.register("churn_owner").await;
    let mut peers = Vec::with_capacity(12);
    for i in 0..12 {
        peers.push(server.register(&format!("churn_u{i:02}")).await);
    }

    let initial_ids: Vec<Uuid> = peers[..6].iter().map(|u| u.user.id).collect();
    let group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&owner.token)
        .json(&json!({
            "name": "Churn Group",
            "member_ids": initial_ids
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Seed a few messages so read cursors have sequence numbers to advance to.
    for i in 0..4 {
        let resp = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&owner.token)
            .json(&json!({
                "conversation_id": group.id,
                "body": format!("seed-{i}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Launch a heavy parallel storm of adds, renames, kicks, self-leaves,
    // read-cursor updates, and message sends on the exact same group.
    let mut handles = Vec::new();

    // Parallel adds of peers[6..12]
    for peer in &peers[6..12] {
        let client = server.client.clone();
        let url = server.url(&format!("/api/v1/conversations/{}/members", group.id));
        let token = owner.token.clone();
        let uid = peer.user.id;
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(url)
                .bearer_auth(token)
                .json(&json!({ "user_id": uid }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }));
    }

    // Parallel renames
    for i in 0..6 {
        let client = server.client.clone();
        let url = server.url(&format!("/api/v1/conversations/{}", group.id));
        let token = owner.token.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .patch(url)
                .bearer_auth(token)
                .json(&json!({ "name": format!("Churn Renamed {i}") }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }));
    }

    // Parallel read-cursor updates racing with removals for peers[0..4]
    for peer in &peers[0..4] {
        let client = server.client.clone();
        let read_url = server.url(&format!("/api/v1/conversations/{}/read", group.id));
        let peer_token = peer.token.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(read_url)
                .bearer_auth(peer_token)
                .json(&json!({ "seq": 10 }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(resp.status(), StatusCode::OK | StatusCode::FORBIDDEN),
                "unexpected read status during churn: {}",
                resp.status()
            );
        }));

        let client = server.client.clone();
        let kick_url = server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            group.id, peer.user.id
        ));
        let owner_token = owner.token.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .delete(kick_url)
                .bearer_auth(owner_token)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }));
    }

    // Parallel message sends from staying and departing members
    for (idx, peer) in peers[0..6].iter().enumerate() {
        let client = server.client.clone();
        let msg_url = server.url("/api/v1/messages");
        let peer_token = peer.token.clone();
        let conv_id = group.id;
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(msg_url)
                .bearer_auth(peer_token)
                .json(&json!({
                    "conversation_id": conv_id,
                    "body": format!("churn message {idx}")
                }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(resp.status(), StatusCode::CREATED | StatusCode::FORBIDDEN),
                "unexpected send status during churn: {}",
                resp.status()
            );
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    // Re-add one removed member (peers[0]) to verify no stale read cursor survived in db-engine!
    let readd = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(&owner.token)
        .json(&json!({ "user_id": peers[0].user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(readd.status(), StatusCode::OK);

    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must be 100% IN SYNC after heavy concurrent membership churn: {:?}",
        audit.discrepancies
    );

    // Also verify MirrorMode::Async under parallel churn on the same conversation.
    let async_tempdir = tempfile::tempdir().unwrap();
    let async_db_path = async_tempdir.path().join("async_churn.db");
    let async_pg_pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&server.db_url)
        .await
        .unwrap();
    let async_store = MirroredStore::new_with_mode(
        PostgresStore::new(async_pg_pool),
        CustomDbStore::open(&async_db_path).unwrap(),
        64,
        MirrorMode::Async,
    );
    async_store.backfill_custom_db_if_empty().await.unwrap();

    let mut async_handles = Vec::new();
    for i in 0..4 {
        let s = async_store.clone();
        let cid = group.id;
        let actor = owner.user.id;
        async_handles.push(tokio::spawn(async move {
            let _ = s.rename_conversation(cid, actor, &format!("Async Churn {i}")).await;
        }));
        let s = async_store.clone();
        let cid = group.id;
        let sender = owner.user.id;
        async_handles.push(tokio::spawn(async move {
            let _ = s
                .create_message(&NewMessage {
                    id: Uuid::new_v4(),
                    conversation_id: cid,
                    sender_id: sender,
                    recipient_id: None,
                    content_type: "text/plain".into(),
                    body: format!("async msg {i}"),
                    attachment_id: None,
                    created_at: messenger_server::models::utc_now_micros(),
                })
                .await;
        }));
        let s = async_store.clone();
        let cid = group.id;
        let target = peers[1 + i % 3].user.id;
        let actor = owner.user.id;
        async_handles.push(tokio::spawn(async move {
            let _ = s.add_conversation_member(cid, actor, target).await;
            let _ = s.mark_conversation_read(cid, target, 100).await;
            let _ = s.remove_conversation_member(cid, actor, target).await;
        }));
    }
    for h in async_handles {
        h.await.unwrap();
    }

    let async_audit = async_store.run_full_audit().await.unwrap();
    assert!(
        async_audit.in_sync,
        "MirrorMode::Async audit must be 100% IN SYNC after concurrent churn: {:?}",
        async_audit.discrepancies
    );
    async_store.shutdown().await;
}

#[tokio::test]
async fn group_chat_input_caps_invisible_names_and_creation_rate_limit() {
    use messenger_server::models::MAX_GROUP_MEMBERS;

    let server = TestServer::start().await;
    let alice = server.register("cap_alice").await;
    let bob = server.register("cap_bob").await;
    let charlie = server.register("cap_charlie").await;

    // 1. Oversized raw member_ids (> MAX_GROUP_MEMBERS * 2) rejected upfront with 400.
    let huge_dupes = vec![bob.user.id; MAX_GROUP_MEMBERS * 2 + 1];
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Too Many Entries", "member_ids": huge_dupes }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Combined member_ids + member_usernames > MAX_GROUP_MEMBERS * 2 rejected upfront with 400.
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&alice.token)
            .json(&json!({
                "name": "Combined Cap",
                "member_ids": vec![bob.user.id; MAX_GROUP_MEMBERS + 1],
                "member_usernames": vec!["cap_bob"; MAX_GROUP_MEMBERS]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 2. Mixed zero-width / U+2028 / U+2029 group names rejected on create & rename.
    for bad_name in [
        "Design\u{200b}",
        "Line1\u{2028}Line2",
        "Para1\u{2029}Para2",
        "Bom\u{feff}Name",
        "Soft\u{00ad}Hyphen",
    ] {
        assert_eq!(
            server
                .client
                .post(server.url("/api/v1/conversations/group"))
                .bearer_auth(&alice.token)
                .json(&json!({ "name": bad_name, "member_ids": [bob.user.id] }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST,
            "expected bad group name {bad_name:?} to return 400"
        );
    }

    // Valid emoji ZWJ group name succeeds (201) and rejects bad rename (400).
    let zwj_resp = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Family 👨\u{200d}👩\u{200d}👧\u{200d}👦",
            "member_ids": [bob.user.id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(zwj_resp.status(), StatusCode::CREATED);
    let zwj_group: Conversation = zwj_resp.json().await.unwrap();

    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", zwj_group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Spoof\u{200b}Name" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", zwj_group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "name": "Break\u{2028}Line" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 3. Per-user group creation rate limit (20/min): bob creates 20 groups (201),
    //    21st returns 429, while charlie is unaffected and still gets 201.
    for i in 0..20 {
        let resp = server
            .client
            .post(server.url("/api/v1/conversations/group"))
            .bearer_auth(&bob.token)
            .json(&json!({
                "name": format!("Rate Test {i}"),
                "member_ids": [alice.user.id]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "group #{i} should succeed");
    }

    let throttled = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&bob.token)
        .json(&json!({
            "name": "Rate Test 21",
            "member_ids": [alice.user.id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    let charlie_ok = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&charlie.token)
        .json(&json!({
            "name": "Charlie Group",
            "member_ids": [alice.user.id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(charlie_ok.status(), StatusCode::CREATED);

    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must stay in sync after caps/rate-limit tests: {:?}",
        audit.discrepancies
    );
}

#[tokio::test]
async fn login_rate_limit_blocks_parallel_burst_and_isolates_client_ips() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use tower::Service;

    let server = TestServer::start().await;
    let _alice = server.register("alice").await;
    let _bob = server.register("bob").await;

    // 1. Parallel burst of 20 simultaneous wrong-password guesses for alice over real TCP
    //    must be capped strictly at 10 (10 x 401 + 10 x 429, never >10 x 401).
    let burst_futs = (0..20).map(|i| {
        let client = server.client.clone();
        let url = server.url("/api/v1/auth/login");
        async move {
            client
                .post(url)
                .json(&json!({
                    "username": "alice",
                    "password": format!("wrong-burst-password-{i}")
                }))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let statuses = join_all(burst_futs).await;
    let unauthorized_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::UNAUTHORIZED)
        .count();
    let busy_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::SERVICE_UNAVAILABLE)
        .count();
    let throttled_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        (8..=10).contains(&unauthorized_count),
        "parallel login burst must verify 8..=10 attempts (never >10): {statuses:?}"
    );
    assert_eq!(
        unauthorized_count + busy_count,
        10,
        "all 10 reserved rate-limit slots must complete as 401 or 503 permit timeout: {statuses:?}"
    );
    assert_eq!(
        throttled_count, 10,
        "remaining 10 burst requests must return 429 immediately: {statuses:?}"
    );

    // 2. Direct router invocation with distinct ConnectInfo<SocketAddr> IPs verifies:
    //    (a) Attacker IP 198.51.100.10 gets blocked at 10 failures for alice,
    //        while legitimate alice from 203.0.113.20 STILL logs in with 200 OK!
    //    (b) Attacker IP 198.51.100.10 spraying 20 more usernames hits the 30/min per-IP
    //        cap and gets 429 on bob, while bob from 203.0.113.20 still gets 200 OK!
    let app = build_router(AppState::with_admin_token(
        server.store.clone(),
        Some(ADMIN_TOKEN.into()),
    ));

    let send_login_from_ip = |router: axum::Router, ip: [u8; 4], username: &str, password: &str| {
        let mut svc = router;
        let payload = serde_json::to_vec(&json!({
            "username": username,
            "password": password,
        }))
        .unwrap();
        async move {
            let mut req = Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((ip, 44321))));
            std::future::poll_fn(|cx| Service::<Request<Body>>::poll_ready(&mut svc, cx))
                .await
                .unwrap();
            svc.call(req).await.unwrap().status()
        }
    };

    let attacker_ip = [198, 51, 100, 10];
    let legit_ip = [203, 0, 113, 20];

    for i in 0..10 {
        assert_eq!(
            send_login_from_ip(app.clone(), attacker_ip, "alice", &format!("bad-pw-{i}")).await,
            axum::http::StatusCode::UNAUTHORIZED
        );
    }
    // 11th from attacker IP for alice is blocked with 429.
    assert_eq!(
        send_login_from_ip(app.clone(), attacker_ip, "alice", TEST_PASSWORD).await,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    // Legitimate alice from a different IP is NOT locked out!
    assert_eq!(
        send_login_from_ip(app.clone(), legit_ip, "alice", TEST_PASSWORD).await,
        axum::http::StatusCode::OK
    );

    // Spray 20 more wrong passwords across other usernames from attacker_ip (total 30 failures for IP).
    for i in 0..20 {
        let user = format!("spray_user_{i}");
        assert_eq!(
            send_login_from_ip(app.clone(), attacker_ip, &user, "spray-password-123").await,
            axum::http::StatusCode::UNAUTHORIZED
        );
    }
    // 31st attempt from attacker_ip (even valid bob) hits per-IP 30/min limit -> 429.
    assert_eq!(
        send_login_from_ip(app.clone(), attacker_ip, "bob", TEST_PASSWORD).await,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    // Legitimate bob from another IP still succeeds.
    assert_eq!(
        send_login_from_ip(app.clone(), legit_ip, "bob", TEST_PASSWORD).await,
        axum::http::StatusCode::OK
    );
}

#[tokio::test]
async fn registration_policy_open_invite_only_and_disabled() {
    // 1. Default open registration mode.
    let open_server = TestServer::start().await;
    let health: Value = open_server
        .client
        .get(open_server.url("/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["registration_mode"], "open");
    let _alice = open_server.register("alice").await;

    // 2. Disabled registration mode (`ALLOW_REGISTRATION=false`).
    let disabled_server = TestServer::start_with_state(Some(ADMIN_TOKEN), |s| {
        s.with_allow_registration(false)
            .with_registration_invite_code(Some("ignored-when-disabled".to_string().into()))
    })
    .await;
    let health: Value = disabled_server
        .client
        .get(disabled_server.url("/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["registration_mode"], "disabled");

    let reg_disabled = disabled_server
        .client
        .post(disabled_server.url("/api/v1/users/register"))
        .json(&json!({
            "username": "bob",
            "password": TEST_PASSWORD,
            "invite_code": "ignored-when-disabled"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_disabled.status(), StatusCode::FORBIDDEN);

    // 3. Invite-only registration mode (`REGISTRATION_INVITE_CODE=...`).
    let invite_server = TestServer::start_with_state(Some(ADMIN_TOKEN), |s| {
        s.with_allow_registration(true)
            .with_registration_invite_code(Some("pi-invite-2026".to_string().into()))
    })
    .await;
    let health: Value = invite_server
        .client
        .get(invite_server.url("/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["registration_mode"], "invite_only");

    // Missing invite code -> 403.
    let missing_code = invite_server
        .client
        .post(invite_server.url("/api/v1/users/register"))
        .json(&json!({ "username": "carol", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_code.status(), StatusCode::FORBIDDEN);

    // Wrong invite code -> 403.
    let wrong_code = invite_server
        .client
        .post(invite_server.url("/api/v1/users/register"))
        .json(&json!({
            "username": "carol",
            "password": TEST_PASSWORD,
            "invite_code": "wrong-code"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_code.status(), StatusCode::FORBIDDEN);

    // Correct invite code -> 201 Created.
    let valid_code = invite_server
        .client
        .post(invite_server.url("/api/v1/users/register"))
        .json(&json!({
            "username": "carol",
            "password": TEST_PASSWORD,
            "invite_code": "pi-invite-2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(valid_code.status(), StatusCode::CREATED);
    let auth: AuthResponse = valid_code.json().await.unwrap();
    assert_eq!(auth.user.username, "carol");

    let audit = invite_server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn registration_per_ip_rate_limiting_and_invite_brute_force_protection() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use futures_util::future::join_all;
    use std::net::SocketAddr;
    use tower::Service;

    let server = TestServer::start().await;

    let send_register_from_ip = |router: axum::Router,
                                 ip: [u8; 4],
                                 username: &str,
                                 password: &str,
                                 invite_code: Option<&str>| {
        let mut svc = router;
        let mut body = json!({
            "username": username,
            "password": password,
        });
        if let Some(code) = invite_code {
            body["invite_code"] = json!(code);
        }
        let payload = serde_json::to_vec(&body).unwrap();
        async move {
            let mut req = Request::builder()
                .method("POST")
                .uri("/api/v1/users/register")
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((ip, 44321))));
            std::future::poll_fn(|cx| Service::<Request<Body>>::poll_ready(&mut svc, cx))
                .await
                .unwrap();
            svc.call(req).await.unwrap().status()
        }
    };

    // 1. Invite-only mode: >10 failed invite-code attempts from one IP return 429
    //    (checked BEFORE verifying the invite code), while a different IP is unaffected.
    let invite_app = build_router(
        AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
            .with_allow_registration(true)
            .with_registration_invite_code(Some("secret-invite-42".to_string().into())),
    );
    let attacker_ip = [198, 51, 100, 10];
    let legit_ip = [203, 0, 113, 20];

    for i in 0..10 {
        assert_eq!(
            send_register_from_ip(
                invite_app.clone(),
                attacker_ip,
                &format!("brute_{i}"),
                TEST_PASSWORD,
                Some(&format!("wrong-guess-{i}")),
            )
            .await,
            axum::http::StatusCode::FORBIDDEN
        );
    }
    // 11th attempt from attacker_ip is throttled with 429 even if it submits the right invite code!
    assert_eq!(
        send_register_from_ip(
            invite_app.clone(),
            attacker_ip,
            "brute_valid_after_lockout",
            TEST_PASSWORD,
            Some("secret-invite-42"),
        )
        .await,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    // Legitimate user from another IP is completely unaffected and registers cleanly.
    assert_eq!(
        send_register_from_ip(
            invite_app.clone(),
            legit_ip,
            "legit_invite_user",
            TEST_PASSWORD,
            Some("secret-invite-42"),
        )
        .await,
        axum::http::StatusCode::CREATED
    );

    // Parallel burst from a fresh attacker IP must also cap at 10 invite checks (remaining -> 429).
    let burst_ip = [198, 51, 100, 99];
    let burst_statuses = join_all((0..16).map(|i| {
        let app = invite_app.clone();
        async move {
            send_register_from_ip(
                app,
                burst_ip,
                &format!("burst_{i}"),
                TEST_PASSWORD,
                Some(&format!("burst-wrong-{i}")),
            )
            .await
        }
    }))
    .await;
    let forbidden = burst_statuses
        .iter()
        .filter(|&&s| s == axum::http::StatusCode::FORBIDDEN)
        .count();
    let throttled = burst_statuses
        .iter()
        .filter(|&&s| s == axum::http::StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(forbidden, 10, "parallel burst statuses: {burst_statuses:?}");
    assert_eq!(throttled, 6, "parallel burst statuses: {burst_statuses:?}");

    // 2. Open mode: total registration attempts per IP capped at 20 / 60s; other IP unaffected.
    let open_app = build_router(
        AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
            .with_allow_registration(true),
    );
    let spam_ip = [192, 0, 2, 55];
    let clean_ip = [192, 0, 2, 88];
    for i in 0..20 {
        // Use a short password so validation fails fast (400) while still counting against
        // the 20/min per-IP total registration attempt bucket.
        assert_eq!(
            send_register_from_ip(open_app.clone(), spam_ip, &format!("spam_{i}"), "short", None)
                .await,
            axum::http::StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        send_register_from_ip(open_app.clone(), spam_ip, "spam_21", TEST_PASSWORD, None).await,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send_register_from_ip(open_app.clone(), clean_ip, "clean_open_user", TEST_PASSWORD, None)
            .await,
        axum::http::StatusCode::CREATED
    );
}

#[tokio::test]
async fn message_and_attachment_rate_limits_and_concurrent_storage_quota_507() {
    // Part A: Message rate limit (5/min across HTTP + WS) & concurrent attachment disk quota (250 bytes).
    let server = TestServer::start_with_state(Some(ADMIN_TOKEN), |s| {
        s.with_max_messages_per_minute(5)
            .with_max_attachments_per_minute(10)
            .with_max_total_attachment_bytes(250)
    })
    .await;

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;

    // 3 HTTP messages succeed (201).
    for i in 0..3 {
        let resp = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&json!({ "conversation_id": conv.id, "body": format!("http-{i}") }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // 2 WS messages succeed (MessageAck), bringing alice to 5/min.
    let mut alice_ws = server.connect_ws(&alice.token).await;
    for i in 0..2 {
        alice_ws
            .send(WsMsg::Text(
                json!({
                    "type": "send_message",
                    "client_msg_id": format!("ws-ok-{i}"),
                    "conversation_id": conv.id,
                    "body": format!("ws-{i}")
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        match next_ws_frame(&mut alice_ws).await {
            ServerWsMessage::MessageAck { client_msg_id, .. } => {
                assert_eq!(client_msg_id.as_deref(), Some(format!("ws-ok-{i}").as_str()));
            }
            other => panic!("expected MessageAck, got {other:?}"),
        }
    }

    // 6th message via HTTP -> 429 Too Many Requests.
    let http_throttled = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": "over-limit-http" }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // 6th message via WS -> Error { code: "rate_limited" }.
    alice_ws
        .send(WsMsg::Text(
            json!({
                "type": "send_message",
                "client_msg_id": "ws-throttled",
                "conversation_id": conv.id,
                "body": "over-limit-ws"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    match next_ws_frame(&mut alice_ws).await {
        ServerWsMessage::Error {
            client_msg_id,
            code,
            ..
        } => {
            assert_eq!(client_msg_id.as_deref(), Some("ws-throttled"));
            assert_eq!(code, "rate_limited");
        }
        other => panic!("expected rate_limited Error frame, got {other:?}"),
    }

    // Bob is unaffected by Alice's message rate limit.
    let bob_ok = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&bob.token)
        .json(&json!({ "conversation_id": conv.id, "body": "bob-still-allowed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_ok.status(), StatusCode::CREATED);

    // Concurrent attachment uploads racing against a 250-byte global quota:
    // Each valid PNG is exactly 100 bytes, so at most 2 (200 <= 250) can succeed
    // and the remaining 4 MUST fail with 507 Insufficient Storage.
    let mut png_100 = b"\x89PNG\r\n\x1a\n".to_vec();
    png_100.resize(100, 0x42);
    let upload_futs = (0..6).map(|i| {
        let client = server.client.clone();
        let url = server.url(&format!("/api/v1/conversations/{}/images", conv.id));
        let token = if i % 2 == 0 {
            alice.token.clone()
        } else {
            bob.token.clone()
        };
        let payload = png_100.clone();
        async move {
            client
                .post(url)
                .bearer_auth(token)
                .header("x-filename", format!("img_{i}.png"))
                .body(payload)
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let upload_statuses = join_all(upload_futs).await;
    let created_count = upload_statuses
        .iter()
        .filter(|&&s| s == StatusCode::CREATED)
        .count();
    let quota_exceeded_count = upload_statuses
        .iter()
        .filter(|&&s| s == StatusCode::INSUFFICIENT_STORAGE)
        .count();
    assert_eq!(
        created_count, 2,
        "exactly 2 x 100-byte uploads should fit in 250-byte quota: {upload_statuses:?}"
    );
    assert_eq!(
        quota_exceeded_count, 4,
        "remaining 4 concurrent uploads must return 507 Insufficient Storage: {upload_statuses:?}"
    );

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.attachments_checked, 2);

    // Part B: Per-user attachment upload rate limit (3/min -> 4th returns 429).
    let rate_server = TestServer::start_with_state(Some(ADMIN_TOKEN), |s| {
        s.with_max_attachments_per_minute(3)
            .with_max_total_attachment_bytes(0)
    })
    .await;
    let u1 = rate_server.register("uploader1").await;
    let u2 = rate_server.register("uploader2").await;
    let c = rate_server.direct_conversation(&u1.token, "uploader2").await;

    for i in 0..3 {
        let resp = rate_server
            .client
            .post(rate_server.url(&format!("/api/v1/conversations/{}/images", c.id)))
            .bearer_auth(&u1.token)
            .header("x-filename", format!("ok_{i}.png"))
            .body(png_100.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
    let att_throttled = rate_server
        .client
        .post(rate_server.url(&format!("/api/v1/conversations/{}/images", c.id)))
        .bearer_auth(&u1.token)
        .header("x-filename", "blocked.png")
        .body(png_100.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(att_throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // Second user is unaffected by u1's attachment rate limit.
    let u2_ok = rate_server
        .client
        .post(rate_server.url(&format!("/api/v1/conversations/{}/images", c.id)))
        .bearer_auth(&u2.token)
        .header("x-filename", "u2_ok.png")
        .body(png_100)
        .send()
        .await
        .unwrap();
    assert_eq!(u2_ok.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn group_pre_join_history_visibility_toggle_attachments_summaries_and_backfill() {
    use messenger_server::models::AttachmentMeta;

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;
    let dave = server.register("dave").await;
    let eve = server.register("eve").await;

    let pre_png = b"\x89PNG\r\n\x1a\nPRE-JOIN-SECRET-IMAGE".to_vec();
    let post_png = b"\x89PNG\r\n\x1a\nPOST-JOIN-VISIBLE-IMAGE".to_vec();

    // 1. Create group with default share_history_with_new_members (false).
    let group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Secret Ops",
            "member_ids": [bob.user.id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!group.share_history_with_new_members);

    // Alice uploads pre_att and sends msg 1 with it; Bob sends msg 2.
    let pre_att: AttachmentMeta = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", group.id)))
        .bearer_auth(&alice.token)
        .header("x-filename", "pre_secret.png")
        .body(pre_png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg1: Message = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": "pre-join msg 1",
            "attachment_id": pre_att.id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg1.seq, 1);

    let msg2: Message = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&bob.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": "pre-join msg 2"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg2.seq, 2);

    // 2. Add Charlie while share_history_with_new_members == false.
    let add_charlie = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({ "user_id": charlie.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_charlie.status(), StatusCode::OK);

    // Charlie sees 0 prior messages (both default & before_seq queries).
    let charlie_hist: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", group.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(charlie_hist.messages.is_empty());
    assert!(!charlie_hist.has_more);

    let charlie_before: MessagesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/messages?before_seq=10",
            group.id
        )))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(charlie_before.messages.is_empty());
    assert!(!charlie_before.has_more);

    // Charlie's conversation summary has last_message: None and unread_count: 0.
    let charlie_convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(charlie_convs.conversations.len(), 1);
    assert_eq!(charlie_convs.conversations[0].last_message, None);
    assert_eq!(charlie_convs.conversations[0].unread_count, 0);
    assert_eq!(charlie_convs.conversations[0].last_read_seq, 2);
    assert!(!charlie_convs.conversations[0].share_history_with_new_members);

    // Charlie gets 403 trying to download pre-join attachment by UUID; Alice & Bob get 200.
    assert_eq!(
        server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", pre_att.id)))
            .bearer_auth(&charlie.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", pre_att.id)))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. Send post-join message 3 (with post_att) and message 4.
    let post_att: AttachmentMeta = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", group.id)))
        .bearer_auth(&alice.token)
        .header("x-filename", "post_visible.png")
        .body(post_png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg3: Message = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": "post-join msg 3",
            "attachment_id": post_att.id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg3.seq, 3);

    let msg4: Message = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&bob.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": "post-join msg 4"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg4.seq, 4);

    // Charlie sees ONLY [3, 4], gets unread_count == 2, last_message == msg4, can download post_att,
    // and still gets 403 on pre_att.
    let charlie_hist2: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", group.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        charlie_hist2.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![3, 4]
    );
    let charlie_before4: MessagesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/messages?before_seq=4&limit=10",
            group.id
        )))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        charlie_before4.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![3]
    );
    assert!(!charlie_before4.has_more);

    let charlie_convs2: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(charlie_convs2.conversations[0].unread_count, 2);
    assert_eq!(
        charlie_convs2.conversations[0]
            .last_message
            .as_ref()
            .map(|m| m.seq),
        Some(4)
    );
    let post_dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", post_att.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap();
    assert_eq!(post_dl.status(), StatusCode::OK);
    assert_eq!(post_dl.bytes().await.unwrap().as_ref(), post_png.as_slice());

    assert_eq!(
        server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", pre_att.id)))
            .bearer_auth(&charlie.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. PATCH /api/v1/conversations/{id} validation & toggle to share_history_with_new_members = true.
    // Empty PATCH returns 400.
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    // Non-owner cannot toggle -> 403.
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
            .bearer_auth(&bob.token)
            .json(&json!({ "share_history_with_new_members": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let mut bob_ws = server.connect_ws(&bob.token).await;
    let toggled: Conversation = server
        .client
        .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({ "share_history_with_new_members": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(toggled.share_history_with_new_members);
    assert_eq!(toggled.name.as_deref(), Some("Secret Ops"));

    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::ConversationUpdated { conversation } => {
            assert_eq!(conversation.id, group.id);
            assert!(conversation.share_history_with_new_members);
        }
        other => panic!("expected ConversationUpdated on toggle, got {other:?}"),
    }

    // 5. Add Dave AFTER toggle -> Dave sees ALL 4 messages and BOTH attachments,
    //    while Charlie retains their original pre-toggle visible_from_seq = 2.
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "user_id": dave.user.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dave_hist: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", group.id)))
        .bearer_auth(&dave.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        dave_hist.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    let dave_convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(&dave.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dave_convs.conversations[0].unread_count, 4);
    assert_eq!(dave_convs.conversations[0].last_read_seq, 0);
    assert_eq!(
        server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", pre_att.id)))
            .bearer_auth(&dave.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Previously restricted Charlie still cannot see seq 1-2 or pre_att.
    let charlie_still_restricted: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", group.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        charlie_still_restricted
            .messages
            .iter()
            .map(|m| m.seq)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );

    // 6. Group created with share_history_with_new_members: true from the start.
    let open_group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Open History",
            "member_ids": [bob.user.id],
            "share_history_with_new_members": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(open_group.share_history_with_new_members);

    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&json!({ "conversation_id": open_group.id, "body": "open-1" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", open_group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "user_id": eve.user.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let eve_hist: MessagesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/messages",
            open_group.id
        )))
        .bearer_auth(&eve.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        eve_hist.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![1]
    );

    // 7. Full audit & live validation stats must be 100% IN SYNC with zero mismatches.
    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "write errors: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "read mismatches: {stats:?}");
    assert_eq!(stats.read_errors, 0, "read errors: {stats:?}");

    let audit = server.audit().await;
    assert!(
        audit.in_sync,
        "audit must be 100% in sync: {:?}",
        audit.discrepancies
    );

    // 8. Fresh startup backfill from Postgres into empty db-engine preserves
    //    share_history_with_new_members and visible_from_seq with 100% parity!
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_db_path = fresh_dir.path().join("backfilled_visibility.db");
    let backfilled = open_store(&server.db_url, &fresh_db_path).await;
    let summary = backfilled.backfill_custom_db_if_empty().await.unwrap();
    assert!(!summary.skipped);

    let backfilled_audit = backfilled.run_full_audit().await.unwrap();
    assert!(
        backfilled_audit.in_sync,
        "backfilled store audit must be 100% in sync: {:?}",
        backfilled_audit.discrepancies
    );
    // Verify shadow-read parity on backfilled store for restricted member Charlie.
    let bf_charlie_msgs = backfilled
        .list_messages_for_user(group.id, charlie.user.id, 0, 10)
        .await
        .unwrap();
    assert_eq!(
        bf_charlie_msgs.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![3, 4]
    );
    let bf_charlie_sums = backfilled
        .list_user_conversation_summaries(charlie.user.id)
        .await
        .unwrap();
    assert_eq!(bf_charlie_sums[0].unread_count, 2);
    let bf_stats = backfilled.validation_stats();
    assert_eq!(bf_stats.read_mismatches, 0);
    assert_eq!(bf_stats.read_errors, 0);
    backfilled.shutdown().await;

    // 9. Removing Charlie and re-adding Charlie while share_history_with_new_members == true
    //    clears the old cutoff so Charlie now gets visible_from_seq = 0 and sees all 4 messages + pre_att.
    assert_eq!(
        server
            .client
            .delete(server.url(&format!(
                "/api/v1/conversations/{}/members/{}",
                group.id, charlie.user.id
            )))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
            .bearer_auth(&alice.token)
            .json(&json!({ "user_id": charlie.user.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let charlie_readded_hist: MessagesListResponse = server
        .client
        .get(server.url(&format!("/api/v1/conversations/{}/messages", group.id)))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        charlie_readded_hist
            .messages
            .iter()
            .map(|m| m.seq)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    assert_eq!(
        server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", pre_att.id)))
            .bearer_auth(&charlie.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let final_audit = server.audit().await;
    assert!(
        final_audit.in_sync,
        "audit after remove+readd must stay 100% in sync: {:?}",
        final_audit.discrepancies
    );
}




