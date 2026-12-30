use super::*;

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
    let certs = generate_test_tls_certs();
    let ca_path = certs.ca_path;
    let cert_path = certs.cert_path;
    let key_path = certs.key_path;

    // 2. Spin up isolated store + native TLS server.
    let isolated = create_isolated_pg_db().await;
    let _db_guard = isolated.guard;

    let tempdir = tempfile::tempdir().unwrap();
    let store = open_store(&isolated.db_url, &tempdir.path().join("tls.db")).await;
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
    let reqwest_ca = reqwest::Certificate::from_pem(certs.ca_pem.as_bytes()).unwrap();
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
            id: Uuid::new_v4(),
            token: "legacy-raw-token-no-expiry".into(),
            user_id: Uuid::new_v4(),
            user_agent: None,
            created_at: now - time::Duration::days(10),
            last_seen_at: now - time::Duration::days(10),
            expires_at: None,
        })
        .await
        .unwrap();
    store
        .custom_db()
        .put_session(Session {
            id: Uuid::new_v4(),
            token: "legacy-raw-token-with-expiry".into(),
            user_id: Uuid::new_v4(),
            user_agent: None,
            created_at: now - time::Duration::days(1),
            last_seen_at: now - time::Duration::days(1),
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
    let post_v4_now = utc_now_micros();
    let post_v4_session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: user.id,
        user_agent: None,
        created_at: post_v4_now,
        last_seen_at: post_v4_now,
        expires_at: Some(post_v4_now + time::Duration::days(30)),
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
async fn mirrored_store_truncates_sub_microsecond_session_timestamps_and_keeps_parity() {
    use messenger_server::crypto;
    use messenger_server::models::Session;

    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    // Deliberately construct timestamps with non-zero sub-microsecond nanoseconds (e.g. +789ns).
    let base = time::OffsetDateTime::now_utc();
    let with_sub_us = base
        .replace_nanosecond((base.nanosecond() / 1_000) * 1_000 + 789)
        .unwrap();
    let session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: alice.user.id,
        user_agent: Some("SubMicroClient/1.0".into()),
        created_at: with_sub_us,
        last_seen_at: with_sub_us,
        expires_at: Some(with_sub_us + time::Duration::days(30)),
    };
    server.store.create_session(&session).await.unwrap();

    let touched_sub_us = with_sub_us + time::Duration::seconds(10);
    assert!(
        server
            .store
            .touch_session(alice.user.id, &session.token, touched_sub_us)
            .await
            .unwrap()
    );

    // Shadow reads must match with zero read mismatches.
    let fetched = server.store.get_session(&session.token).await.unwrap().unwrap();
    assert_eq!(fetched.created_at.nanosecond() % 1_000, 0);
    assert_eq!(fetched.last_seen_at.nanosecond() % 1_000, 0);
    assert_eq!(fetched.expires_at.unwrap().nanosecond() % 1_000, 0);

    let stats = server.store.validation_stats();
    assert_eq!(
        stats.read_mismatches, 0,
        "sub-microsecond timestamps must never cause read mismatches: {:?}",
        stats.recent_discrepancies
    );
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn migrate_v7_upgrades_pre_v7_postgres_and_raw_custom_db_in_sync() {
    use messenger_server::crypto;
    use messenger_server::models::{User, UserCredentials, utc_now_micros};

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

    // Copy migrations 0001..=0006 into a temp dir so PG starts at the exact pre-v7 schema.
    let mig_dir = tempfile::tempdir().expect("temp migrations dir");
    for file in [
        "0001_initial.sql",
        "0002_read_cursors.sql",
        "0003_attachments.sql",
        "0004_auth_passwords.sql",
        "0005_group_chats.sql",
        "0006_group_history_visibility.sql",
    ] {
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("migrations")
                .join(file),
            mig_dir.path().join(file),
        )
        .expect("copy pre-v7 migration");
    }

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&test_db_url)
        .await
        .expect("connect test db");
    let pre_v7_migrator = sqlx::migrate::Migrator::new(mig_dir.path())
        .await
        .expect("load pre-v7 migrator");
    pre_v7_migrator
        .run(&pool)
        .await
        .expect("run pre-v7 migrations");

    let now = utc_now_micros();
    let user_id = Uuid::new_v4();
    let pw_hash = crypto::hash_password(TEST_PASSWORD).unwrap();
    let live_tok_hash = crypto::hash_session_token(&crypto::generate_session_token());
    let expired_tok_hash = crypto::hash_session_token(&crypto::generate_session_token());
    let live_created = now - time::Duration::hours(3);
    let live_expires = now + time::Duration::days(25);
    let exp_created = now - time::Duration::days(40);
    let exp_expires = now - time::Duration::days(10);

    // Seed pre-v7 PG user + 1 live session + 1 expired session (pre-v7 schema has no id/user_agent/last_seen_at).
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind("legacy_user")
    .bind(&pw_hash)
    .bind(live_created)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&live_tok_hash)
    .bind(user_id)
    .bind(live_created)
    .bind(live_expires)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&expired_tok_hash)
    .bind(user_id)
    .bind(exp_created)
    .bind(exp_expires)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Seed matching pre-v7 db-engine file with raw pre-v7 JSON sessions and meta:auth_v4_migrated=1.
    let db_dir = tempfile::tempdir().expect("temp db dir");
    let custom_db_path = db_dir.path().join("pre_v7_custom.db");
    {
        let engine = db_engine::Engine::open(&custom_db_path).expect("open raw db-engine");
        let creds = UserCredentials {
            user: User {
                id: user_id,
                username: "legacy_user".into(),
                created_at: live_created,
            },
            password_hash: Some(pw_hash),
        };
        engine
            .set(
                format!("user:{user_id}").as_bytes(),
                &serde_json::to_vec(&creds).unwrap(),
            )
            .unwrap();
        engine
            .set(
                b"user_by_name:legacy_user",
                user_id.to_string().as_bytes(),
            )
            .unwrap();
        engine.set(b"meta:auth_v4_migrated", b"1").unwrap();

        for (tok, created, exp) in [
            (&live_tok_hash, live_created, live_expires),
            (&expired_tok_hash, exp_created, exp_expires),
        ] {
            let legacy_json = serde_json::json!({
                "token": tok,
                "user_id": user_id,
                "created_at": created.format(&time::format_description::well_known::Rfc3339).unwrap(),
                "expires_at": exp.format(&time::format_description::well_known::Rfc3339).unwrap(),
            });
            engine
                .set(
                    format!("session:{tok}").as_bytes(),
                    &serde_json::to_vec(&legacy_json).unwrap(),
                )
                .unwrap();
        }
    }

    // Open MirroredStore and run migrate() -> applies 0007_session_management.sql,
    // sweeps expired session, and syncs live PG session (with PG-generated id + last_seen_at) into db-engine.
    let store = open_store(&test_db_url, &custom_db_path).await;
    assert!(!store.custom_db().is_session_v7_migrated().await.unwrap());
    store.migrate().await.unwrap();
    assert!(store.custom_db().is_session_v7_migrated().await.unwrap());

    assert!(
        store.get_session(&expired_tok_hash).await.unwrap().is_none(),
        "expired pre-v7 session must be swept"
    );
    let live_session = store
        .get_session(&live_tok_hash)
        .await
        .unwrap()
        .expect("live pre-v7 session must survive upgrade");
    assert_eq!(live_session.last_seen_at, live_created);
    assert_eq!(
        store
            .custom_db()
            .get_session(live_tok_hash.clone())
            .await
            .unwrap(),
        Some(live_session)
    );

    // Calling migrate() a second time is idempotent and keeps both stores in full sync.
    store.migrate().await.unwrap();
    let audit = store.run_full_audit().await.unwrap();
    assert!(
        audit.in_sync,
        "pre-v7 upgrade audit must be in sync: {:?}",
        audit.discrepancies
    );
    store.shutdown().await;
}

