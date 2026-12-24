use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use uuid::Uuid;

use messenger_server::models::{Conversation, Message, ServerWsMessage};
use messenger_server::routes::{
    AppState, AuthResponse, ConversationsListResponse, MessagesListResponse, build_router,
};
use messenger_server::storage::custom_db::CustomDbStore;
use messenger_server::storage::mirrored::MirroredStore;
use messenger_server::storage::postgres::PostgresStore;
use messenger_server::storage::{AuditReport, DiscrepancyKind, ValidationStats};

struct TestServer {
    addr: SocketAddr,
    base_url: String,
    ws_url: String,
    client: reqwest::Client,
    store: MirroredStore,
    db_name: String,
    admin_url: String,
    _tempdir: TempDir,
}

impl TestServer {
    async fn start() -> Option<Self> {
        let base_db_url = std::env::var("TEST_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .ok()?;

        // Create an isolated temporary PostgreSQL database for this test.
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
            .expect("create test database");
        admin_pool.close().await;

        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&test_db_url)
            .await
            .expect("connect to isolated test db");

        let tempdir = tempfile::tempdir().expect("tempdir for custom db");
        let custom_db_path = tempdir.path().join("custom_test.db");

        let pg_store = PostgresStore::new(pool);
        let custom_store = CustomDbStore::open(&custom_db_path).expect("open custom db");
        let mirrored = MirroredStore::new(pg_store, custom_store, 100);
        mirrored.migrate().await.expect("run migrations");

        let app = build_router(AppState::new(mirrored.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Some(Self {
            addr,
            base_url: format!("http://{addr}"),
            ws_url: format!("ws://{addr}/ws"),
            client: reqwest::Client::new(),
            store: mirrored,
            db_name,
            admin_url,
            _tempdir: tempdir,
        })
    }

    async fn register(&self, username: &str) -> AuthResponse {
        let resp = self
            .client
            .post(format!("{}/api/v1/users/register", self.base_url))
            .json(&json!({ "username": username }))
            .send()
            .await
            .expect("register request");
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json().await.expect("register json")
    }

    async fn cleanup(self) {
        self.store.postgres().pool().close().await;
        if let Ok(admin_pool) = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.admin_url)
            .await
        {
            let _ = sqlx::query(&format!(
                r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
                self.db_name
            ))
            .execute(&admin_pool)
            .await;
            admin_pool.close().await;
        }
    }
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

async fn next_ws_frame(
    stream: &mut (impl StreamExt<Item = Result<WsMsg, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> ServerWsMessage {
    let raw = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("timed out waiting for WS frame")
        .expect("WS stream ended")
        .expect("WS read error");
    let text = raw.into_text().expect("expected text WS frame");
    serde_json::from_str(&text).expect("valid ServerWsMessage JSON")
}

#[tokio::test]
async fn end_to_end_online_1_to_1_websocket_and_full_db_parity() {
    let Some(server) = TestServer::start().await else {
        eprintln!("skipping integration test: DATABASE_URL not set");
        return;
    };

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    // Connect both Alice and Bob over WebSockets.
    let (mut alice_ws, _) = connect_async(format!("{}?token={}", server.ws_url, alice.token))
        .await
        .expect("alice ws connect");
    let (mut bob_ws, _) = connect_async(format!("{}?token={}", server.ws_url, bob.token))
        .await
        .expect("bob ws connect");

    assert!(matches!(
        next_ws_frame(&mut alice_ws).await,
        ServerWsMessage::Connected { user } if user.id == alice.user.id
    ));
    assert!(matches!(
        next_ws_frame(&mut bob_ws).await,
        ServerWsMessage::Connected { user } if user.id == bob.user.id
    ));

    // Alice sends a 1-1 message to Bob over WebSocket.
    alice_ws
        .send(WsMsg::Text(
            json!({
                "type": "send_message",
                "client_msg_id": "tmp-1",
                "recipient_id": bob.user.id,
                "body": "Hey Bob, testing 1-1 chat!"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    // Bob receives the message in real time.
    let bob_received = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected Message frame for Bob, got {other:?}"),
    };
    assert_eq!(bob_received.sender_id, alice.user.id);
    assert_eq!(bob_received.recipient_id, Some(bob.user.id));
    assert_eq!(bob_received.seq, 1);
    assert_eq!(bob_received.body, "Hey Bob, testing 1-1 chat!");

    // Alice receives both Delivered receipt and MessageAck.
    let f1 = next_ws_frame(&mut alice_ws).await;
    let f2 = next_ws_frame(&mut alice_ws).await;
    let frames = [f1, f2];
    assert!(frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::MessageAck { client_msg_id: Some(cid), message }
            if cid == "tmp-1" && message.id == bob_received.id && message.delivered_at.is_some()
    )));
    assert!(frames.iter().any(|f| matches!(
        f,
        ServerWsMessage::Delivered { message_id, .. } if *message_id == bob_received.id
    )));

    // Bob replies using conversation_id.
    bob_ws
        .send(WsMsg::Text(
            json!({
                "type": "send_message",
                "conversation_id": bob_received.conversation_id,
                "body": "Got it, Alice!"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    let alice_received = match next_ws_frame(&mut alice_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected reply Message frame for Alice, got {other:?}"),
    };
    assert_eq!(alice_received.sender_id, bob.user.id);
    assert_eq!(alice_received.seq, 2);
    assert_eq!(alice_received.body, "Got it, Alice!");

    // Fetch conversation list & message history via REST.
    let convs: ConversationsListResponse = server
        .client
        .get(format!("{}/api/v1/conversations", server.base_url))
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

    let history: MessagesListResponse = server
        .client
        .get(format!(
            "{}/api/v1/conversations/{}/messages?after_seq=0&limit=50",
            server.base_url, bob_received.conversation_id
        ))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.messages[0].seq, 1);
    assert_eq!(history.messages[1].seq, 2);
    assert!(history.messages[0].delivered_at.is_some());
    assert!(history.messages[1].delivered_at.is_some());

    // Validate live parity stats and run full 1-to-1 DB audit.
    let stats: ValidationStats = server
        .client
        .get(format!("{}/api/v1/storage/validation", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(stats.writes_attempted > 0);
    assert_eq!(stats.writes_attempted, stats.writes_succeeded);
    assert_eq!(stats.write_errors, 0);
    assert!(stats.reads_checked > 0);
    assert_eq!(stats.reads_checked, stats.reads_matched);
    assert_eq!(stats.read_mismatches, 0);
    assert_eq!(stats.read_errors, 0);
    assert!(stats.custom_db_file_bytes.unwrap_or(0) > 0);

    let audit: AuditReport = server
        .client
        .post(format!("{}/api/v1/storage/audit", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.users_checked, 2);
    assert_eq!(audit.sessions_checked, 2);
    assert_eq!(audit.conversations_checked, 1);
    assert_eq!(audit.messages_checked, 2);

    let _ = alice_ws.close(None).await;
    let _ = bob_ws.close(None).await;
    let _ = server.addr;
    server.cleanup().await;
}

#[tokio::test]
async fn offline_delivery_logout_and_authorization_checks() {
    let Some(server) = TestServer::start().await else {
        eprintln!("skipping integration test: DATABASE_URL not set");
        return;
    };

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let charlie = server.register("charlie").await;

    // Duplicate username should fail with 409 Conflict.
    let dup = server
        .client
        .post(format!("{}/api/v1/users/register", server.base_url))
        .json(&json!({ "username": "Alice" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Self-DM should fail with 400 Bad Request.
    let self_dm = server
        .client
        .post(format!("{}/api/v1/messages", server.base_url))
        .bearer_auth(&alice.token)
        .json(&json!({ "recipient_id": alice.user.id, "body": "talking to myself" }))
        .send()
        .await
        .unwrap();
    assert_eq!(self_dm.status(), StatusCode::BAD_REQUEST);

    // Alice connects via WS, Bob stays offline.
    let (mut alice_ws, _) = connect_async(format!("{}?token={}", server.ws_url, alice.token))
        .await
        .unwrap();
    assert!(matches!(
        next_ws_frame(&mut alice_ws).await,
        ServerWsMessage::Connected { .. }
    ));

    // Alice sends 2 messages while Bob is offline (via HTTP REST).
    let m1: Message = server
        .client
        .post(format!("{}/api/v1/messages", server.base_url))
        .bearer_auth(&alice.token)
        .json(&json!({ "recipient_id": bob.user.id, "body": "Offline msg 1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(m1.delivered_at.is_none());

    let m2: Message = server
        .client
        .post(format!("{}/api/v1/messages", server.base_url))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": m1.conversation_id, "body": "Offline msg 2" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(m2.delivered_at.is_none());
    assert_eq!(m2.seq, 2);

    // Charlie (non-member) must be forbidden from reading or posting to Alice+Bob's conversation.
    let forbidden_read = server
        .client
        .get(format!(
            "{}/api/v1/conversations/{}/messages",
            server.base_url, m1.conversation_id
        ))
        .bearer_auth(&charlie.token)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_read.status(), StatusCode::FORBIDDEN);

    let forbidden_send = server
        .client
        .post(format!("{}/api/v1/messages", server.base_url))
        .bearer_auth(&charlie.token)
        .json(&json!({ "conversation_id": m1.conversation_id, "body": "intruder" }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_send.status(), StatusCode::FORBIDDEN);

    // Bob now comes online over WebSocket -> should receive both pending messages in order!
    let (mut bob_ws, _) = connect_async(format!("{}?token={}", server.ws_url, bob.token))
        .await
        .unwrap();
    assert!(matches!(
        next_ws_frame(&mut bob_ws).await,
        ServerWsMessage::Connected { .. }
    ));

    let recv1 = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected offline message 1, got {other:?}"),
    };
    let recv2 = match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => message,
        other => panic!("expected offline message 2, got {other:?}"),
    };
    assert_eq!(recv1.id, m1.id);
    assert_eq!(recv2.id, m2.id);
    assert!(recv1.delivered_at.is_some());
    assert!(recv2.delivered_at.is_some());

    // Alice receives delivery receipts for both messages.
    let d1 = next_ws_frame(&mut alice_ws).await;
    let d2 = next_ws_frame(&mut alice_ws).await;
    assert!(matches!(d1, ServerWsMessage::Delivered { message_id, .. } if message_id == m1.id));
    assert!(matches!(d2, ServerWsMessage::Delivered { message_id, .. } if message_id == m2.id));

    // Bob logs out -> exercises session delete in both Postgres and db-engine.
    let logout = server
        .client
        .post(format!("{}/api/v1/auth/logout", server.base_url))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let after_logout = server
        .client
        .get(format!("{}/api/v1/users/me", server.base_url))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    // Full audit confirms 100% parity including deleted session & delivered_at updates.
    let audit: AuditReport = server
        .client
        .post(format!("{}/api/v1/storage/audit", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.sessions_checked, 2); // alice + charlie (bob logged out)

    let _ = alice_ws.close(None).await;
    let _ = bob_ws.close(None).await;
    server.cleanup().await;
}

#[tokio::test]
async fn mirrored_validator_detects_custom_db_drift_without_failing_requests() {
    let Some(server) = TestServer::start().await else {
        eprintln!("skipping integration test: DATABASE_URL not set");
        return;
    };

    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let conv: Conversation = server
        .client
        .post(format!("{}/api/v1/conversations/direct", server.base_url))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg: Message = server
        .client
        .post(format!("{}/api/v1/messages", server.base_url))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": "integrity check" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Inject drift directly into db-engine by deleting the message record.
    server
        .store
        .custom_db()
        .debug_delete_raw_key(format!("msg:{}", msg.id))
        .await
        .unwrap();

    // User-facing HTTP read must STILL succeed using PostgreSQL as source of truth.
    let history: MessagesListResponse = server
        .client
        .get(format!(
            "{}/api/v1/conversations/{}/messages",
            server.base_url, conv.id
        ))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].id, msg.id);

    // Live validation telemetry must have recorded the ReadMismatch.
    let stats: ValidationStats = server
        .client
        .get(format!("{}/api/v1/storage/validation", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats.read_mismatches, 1);
    assert_eq!(stats.recent_discrepancies.len(), 1);
    assert_eq!(
        stats.recent_discrepancies[0].kind,
        DiscrepancyKind::ReadMismatch
    );
    assert_eq!(stats.recent_discrepancies[0].operation, "list_messages");

    // Full audit must also flag the missing message in custom DB.
    let audit: AuditReport = server
        .client
        .post(format!("{}/api/v1/storage/audit", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!audit.in_sync);
    assert_eq!(audit.discrepancies.len(), 1);
    assert_eq!(audit.discrepancies[0].entity_type, "message");
    assert_eq!(audit.discrepancies[0].entity_id, msg.id.to_string());

    let _ = bob;
    server.cleanup().await;
}
