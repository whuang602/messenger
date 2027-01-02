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
        for path in ["/api/v1/storage/audit", "/api/v1/storage/reencrypt"] {
            let resp = server
                .client
                .post(server.url(path))
                .header("Authorization", format!("Bearer {token}"))
                .send()
                .await
                .unwrap();
            assert_error(
                resp,
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
            )
            .await;
        }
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
    use messenger_server::crypto::DataCipher;
    use messenger_server::models::sha256_hex;
    use sqlx::Row;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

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
    assert!(pg_body.starts_with("enc:v2:v1:"));
    assert!(!pg_body.contains(secret_body));

    let custom_raw_msg = store.custom_db().get_message(sent.id).await.unwrap().unwrap();
    assert_eq!(custom_raw_msg.body, pg_body);

    let pg_att_bytes: Vec<u8> = sqlx::query("SELECT data FROM attachments WHERE id = $1")
        .bind(att_meta.id)
        .fetch_one(store.postgres().pool())
        .await
        .unwrap()
        .get("data");
    assert!(pg_att_bytes.starts_with(b"MENC\x02\x02v1"));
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

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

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

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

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

async fn register_user(
    client: &reqwest::Client,
    base_url: &str,
    username: &str,
) -> AuthResponse {
    client
        .post(format!("{base_url}/api/v1/users/register"))
        .json(&json!({ "username": username, "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn at_rest_key_rotation_migrates_legacy_v1_and_plaintext_with_full_mirror_parity() {
    use messenger_server::crypto::{
        DataCipher, DataKeyRing, ENCRYPTED_ATTACHMENT_MAGIC, ENCRYPTED_BODY_PREFIX,
    };
    use messenger_server::models::{AttachmentMeta, sha256_hex};
    use messenger_server::storage::ReencryptReport;
    use messenger_server::storage::custom_db::MirrorWrite;
    use sqlx::Row;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

    let tempdir = tempfile::tempdir().unwrap();
    let custom_db_path = tempdir.path().join("rotation_custom.db");

    let legacy_cipher = DataCipher::from_bytes([0x11; 32]);
    let new_cipher = DataCipher::from_bytes([0x22; 32]);

    // Phase 1: Start unencrypted, write plaintext + spoofed prefix plaintext + unencrypted PNG,
    // plus verify POST /api/v1/storage/reencrypt returns 503 when encryption is disabled.
    let store_plain = open_store(&test_db_url, &custom_db_path).await;
    store_plain.migrate().await.unwrap();
    let state_plain = AppState::with_admin_token(store_plain.clone(), Some(ADMIN_TOKEN.into()));
    let listener_plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_plain = listener_plain.local_addr().unwrap();
    let base_plain = format!("http://{addr_plain}");
    let task_plain = tokio::spawn(async move {
        axum::serve(
            listener_plain,
            build_router(state_plain).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &base_plain, "rot_alice").await;
    let bob = register_user(&client, &base_plain, "rot_bob").await;

    // Unencrypted server rejects /api/v1/storage/reencrypt with 503 (and 401 without admin token).
    let unauth_resp = client
        .post(format!("{base_plain}/api/v1/storage/reencrypt"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    let unencrypted_resp = client
        .post(format!("{base_plain}/api/v1/storage/reencrypt"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(unencrypted_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let conv: Conversation = client
        .post(format!("{base_plain}/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "rot_bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let plain_text = "plain-before-encryption";
    let spoofed_prefix_text = "enc:v2:k2_2026:not-actually-ciphertext";
    let msg_plain: Message = client
        .post(format!("{base_plain}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": plain_text }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_spoofed: Message = client
        .post(format!("{base_plain}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": spoofed_prefix_text }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut png_plain = b"\x89PNG\r\n\x1a\n".to_vec();
    png_plain.extend_from_slice(b"PLAINTEXT-PNG-PAYLOAD");
    let att_plain: AttachmentMeta = client
        .post(format!("{base_plain}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "plain.png")
        .body(png_plain.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut png_v1 = b"\x89PNG\r\n\x1a\n".to_vec();
    png_v1.extend_from_slice(b"LEGACY-V1-PNG-PAYLOAD");
    let att_v1: AttachmentMeta = client
        .post(format!("{base_plain}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "legacy.png")
        .body(png_v1.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Seed two legacy v1 messages (linking att_plain and att_v1) + one legacy MENC\x01 attachment
    // identically into both PostgreSQL and db-engine.
    let v1_text_1 = "legacy-v1-secret-message-1";
    let v1_text_2 = "legacy-v1-secret-message-2";
    let msg_v1_1: Message = client
        .post(format!("{base_plain}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": conv.id,
            "body": "placeholder-1",
            "attachment_id": att_plain.id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_v1_2: Message = client
        .post(format!("{base_plain}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": conv.id,
            "body": "placeholder-2",
            "attachment_id": att_v1.id,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let enc_v1_1 = legacy_cipher
        .encrypt_message_body(msg_v1_1.id, conv.id, v1_text_1)
        .unwrap();
    let enc_v1_2 = legacy_cipher
        .encrypt_message_body(msg_v1_2.id, conv.id, v1_text_2)
        .unwrap();
    assert!(enc_v1_1.starts_with(ENCRYPTED_BODY_PREFIX));
    for (id, enc) in [(msg_v1_1.id, &enc_v1_1), (msg_v1_2.id, &enc_v1_2)] {
        sqlx::query("UPDATE messages SET body = $2 WHERE id = $1")
            .bind(id)
            .bind(enc)
            .execute(store_plain.postgres().pool())
            .await
            .unwrap();
        store_plain
            .custom_db()
            .write(MirrorWrite::ReencryptMessage {
                message_id: id,
                new_body: enc.clone(),
            })
            .await
            .unwrap();
    }

    let enc_att_v1 = legacy_cipher
        .encrypt_attachment_bytes(att_v1.id, conv.id, &png_v1)
        .unwrap();
    assert!(enc_att_v1.starts_with(ENCRYPTED_ATTACHMENT_MAGIC));
    sqlx::query("UPDATE attachments SET data = $2 WHERE id = $1")
        .bind(att_v1.id)
        .bind(&enc_att_v1)
        .execute(store_plain.postgres().pool())
        .await
        .unwrap();
    store_plain
        .custom_db()
        .write(MirrorWrite::ReencryptAttachment {
            attachment_id: att_v1.id,
            new_data: enc_att_v1,
        })
        .await
        .unwrap();

    task_plain.abort();
    store_plain.shutdown().await;

    // Phase 2: Reopen with dual-key ring ("k2_2026" active, "v1" read-only legacy).
    let dual_ring = DataKeyRing::from_entries(vec![
        ("k2_2026".into(), new_cipher.clone()),
        ("v1".into(), legacy_cipher),
    ])
    .unwrap();
    let store_dual = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(dual_ring));
    let state_dual = AppState::with_admin_token(store_dual.clone(), Some(ADMIN_TOKEN.into()));
    let listener_dual = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_dual = listener_dual.local_addr().unwrap();
    let base_dual = format!("http://{addr_dual}");
    let task_dual = tokio::spawn(async move {
        axum::serve(
            listener_dual,
            build_router(state_dual).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // All historical rows (plaintext, raw:v1: escaped, legacy enc:v1:, legacy MENC\x01) read cleanly.
    let history_before: MessagesListResponse = client
        .get(format!("{base_dual}/api/v1/conversations/{}/messages", conv.id))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history_before.messages.len(), 4);
    assert_eq!(history_before.messages[0].body, plain_text);
    assert_eq!(history_before.messages[1].body, spoofed_prefix_text);
    assert_eq!(history_before.messages[2].body, v1_text_1);
    assert_eq!(history_before.messages[3].body, v1_text_2);

    // New writes immediately use enc:v2:k2_2026: and MENC\x02\x07k2_2026.
    let fresh_text = "fresh-v2-k2-message";
    let msg_k2: Message = client
        .post(format!("{base_dual}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": fresh_text }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_k2_body: String = sqlx::query("SELECT body FROM messages WHERE id = $1")
        .bind(msg_k2.id)
        .fetch_one(store_dual.postgres().pool())
        .await
        .unwrap()
        .get("body");
    assert!(raw_k2_body.starts_with("enc:v2:k2_2026:"));

    // Validation: bad token -> 401, unknown JSON field -> 400.
    assert_eq!(
        client
            .post(format!("{base_dual}/api/v1/storage/reencrypt"))
            .bearer_auth("wrong-admin-token")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{base_dual}/api/v1/storage/reencrypt"))
            .bearer_auth(ADMIN_TOKEN)
            .json(&json!({ "unknown_field": 1 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Dry-run progress check (0, 0) reports 4 legacy messages + 2 legacy attachments remaining.
    let dry_run: ReencryptReport = client
        .post(format!("{base_dual}/api/v1/storage/reencrypt"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "max_messages": 0, "max_attachments": 0 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_run.active_key_id, "k2_2026");
    assert_eq!(dry_run.messages_reencrypted, 0);
    assert_eq!(dry_run.attachments_reencrypted, 0);
    assert_eq!(dry_run.remaining_messages, 4);
    assert_eq!(dry_run.remaining_attachments, 2);
    assert!(!dry_run.done);

    // Rotate in small batches (2 messages, 1 attachment per request).
    let batch1: ReencryptReport = client
        .post(format!("{base_dual}/api/v1/storage/reencrypt"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "max_messages": 2, "max_attachments": 1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch1.messages_reencrypted, 2);
    assert_eq!(batch1.attachments_reencrypted, 1);
    assert_eq!(batch1.remaining_messages, 2);
    assert_eq!(batch1.remaining_attachments, 1);
    assert!(!batch1.done);

    // Second call with empty body uses defaults and finishes all remaining rows.
    let batch2: ReencryptReport = client
        .post(format!("{base_dual}/api/v1/storage/reencrypt"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch2.messages_reencrypted, 2);
    assert_eq!(batch2.attachments_reencrypted, 1);
    assert_eq!(batch2.remaining_messages, 0);
    assert_eq!(batch2.remaining_attachments, 0);
    assert!(batch2.done);

    // Full parity audit confirms PostgreSQL and db-engine hold identical re-encrypted rows.
    let audit_dual: AuditReport = client
        .post(format!("{base_dual}/api/v1/storage/audit"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        audit_dual.in_sync,
        "post-reencrypt audit discrepancies: {:?}",
        audit_dual.discrepancies
    );
    assert_eq!(audit_dual.messages_checked, 5);
    assert_eq!(audit_dual.attachments_checked, 2);

    task_dual.abort();
    store_dual.shutdown().await;

    // Phase 3: Drop retired "v1" key completely and reopen with ONLY "k2_2026".
    let k2_only_ring = DataKeyRing::from_entries(vec![("k2_2026".into(), new_cipher)]).unwrap();
    let store_k2 = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(k2_only_ring));
    let state_k2 = AppState::with_admin_token(store_k2.clone(), Some(ADMIN_TOKEN.into()));
    let listener_k2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_k2 = listener_k2.local_addr().unwrap();
    let base_k2 = format!("http://{addr_k2}");
    let task_k2 = tokio::spawn(async move {
        axum::serve(
            listener_k2,
            build_router(state_k2).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Every historical message and attachment must decrypt cleanly without "v1".
    let history_after: MessagesListResponse = client
        .get(format!("{base_k2}/api/v1/conversations/{}/messages", conv.id))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history_after.messages.len(), 5);
    assert_eq!(history_after.messages[0].id, msg_plain.id);
    assert_eq!(history_after.messages[0].body, plain_text);
    assert_eq!(history_after.messages[1].id, msg_spoofed.id);
    assert_eq!(history_after.messages[1].body, spoofed_prefix_text);
    assert_eq!(history_after.messages[2].body, v1_text_1);
    assert_eq!(history_after.messages[3].body, v1_text_2);
    assert_eq!(history_after.messages[4].body, fresh_text);

    for (att_id, expected_bytes) in [(att_plain.id, &png_plain), (att_v1.id, &png_v1)] {
        let dl = client
            .get(format!("{base_k2}/api/v1/attachments/{att_id}"))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(
            dl.headers().get("x-content-sha256").unwrap().to_str().unwrap(),
            sha256_hex(expected_bytes)
        );
        assert_eq!(dl.bytes().await.unwrap().as_ref(), expected_bytes.as_slice());
    }

    // Raw DB rows must all use k2_2026 prefix.
    let all_pg_bodies: Vec<String> = sqlx::query_scalar("SELECT body FROM messages")
        .fetch_all(store_k2.postgres().pool())
        .await
        .unwrap();
    assert!(all_pg_bodies.iter().all(|b| b.starts_with("enc:v2:k2_2026:")));
    let all_pg_atts: Vec<Vec<u8>> = sqlx::query_scalar("SELECT data FROM attachments")
        .fetch_all(store_k2.postgres().pool())
        .await
        .unwrap();
    assert!(all_pg_atts.iter().all(|d| d.starts_with(b"MENC\x02\x07k2_2026")));

    let final_audit = store_k2.run_full_audit().await.unwrap();
    assert!(
        final_audit.in_sync,
        "post-key-drop audit discrepancies: {:?}",
        final_audit.discrepancies
    );

    task_k2.abort();
    store_k2.shutdown().await;

    // Post-rotation automatic db-engine compaction must scrub superseded plaintext and legacy v1 frames from disk.
    let raw_db_bytes = std::fs::read(&custom_db_path).expect("read compacted db-engine file");
    for forbidden in [
        plain_text.as_bytes(),
        b"PLAINTEXT-PNG-PAYLOAD".as_slice(),
        b"LEGACY-V1-PNG-PAYLOAD".as_slice(),
        enc_v1_1.as_bytes(),
        enc_v1_2.as_bytes(),
    ] {
        assert!(
            !raw_db_bytes.windows(forbidden.len()).any(|w| w == forbidden),
            "superseded pre-rotation bytes must be compacted out of messenger_custom.db"
        );
    }
}

#[tokio::test]
async fn offline_reencrypt_at_rest_cli_flag_rotates_and_preserves_mirror_parity() {
    use messenger_server::crypto::{DataCipher, DataKeyRing};
    use messenger_server::models::AttachmentMeta;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

    let tempdir = tempfile::tempdir().unwrap();
    let custom_db_path = tempdir.path().join("offline_rotate.db");

    let k1_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    let k2_hex = "4444444444444444444444444444444444444444444444444444444444444444";
    let k1_ring = DataKeyRing::from_entries(vec![(
        "k1".into(),
        DataCipher::from_encoded(k1_hex).unwrap(),
    )])
    .unwrap();

    // Seed message + attachment encrypted under k1.
    let store_k1 = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(k1_ring));
    store_k1.migrate().await.unwrap();
    let state_k1 = AppState::with_admin_token(store_k1.clone(), Some(ADMIN_TOKEN.into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(state_k1).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &base_url, "cli_rot_alice").await;
    let _bob = register_user(&client, &base_url, "cli_rot_bob").await;
    let conv: Conversation = client
        .post(format!("{base_url}/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "cli_rot_bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg: Message = client
        .post(format!("{base_url}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": "offline-rotated-secret" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"OFFLINE-ROTATED-PNG");
    let att: AttachmentMeta = client
        .post(format!("{base_url}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "offline.png")
        .body(png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    task.abort();
    store_k1.shutdown().await;

    let server_bin = env!("CARGO_BIN_EXE_messenger-server");

    // Without encryption keys configured, --reencrypt-at-rest must fail cleanly.
    let fail_output = tokio::process::Command::new(server_bin)
        .arg("--reencrypt-at-rest")
        .env_clear()
        .env("DATABASE_URL", &test_db_url)
        .env("CUSTOM_DB_PATH", &custom_db_path)
        .output()
        .await
        .unwrap();
    assert!(!fail_output.status.success());

    // Run offline rotation from k1 -> k2.
    let ok_output = tokio::process::Command::new(server_bin)
        .arg("--reencrypt-at-rest")
        .env_clear()
        .env("DATABASE_URL", &test_db_url)
        .env("CUSTOM_DB_PATH", &custom_db_path)
        .env("DATA_ENCRYPTION_KEYS", format!("k2:{k2_hex},k1:{k1_hex}"))
        .output()
        .await
        .unwrap();
    assert!(
        ok_output.status.success(),
        "offline --reencrypt-at-rest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_output.stdout),
        String::from_utf8_lossy(&ok_output.stderr)
    );

    // Reopen with ONLY k2 and verify full decryption + 1-to-1 mirror parity.
    let k2_only = DataKeyRing::from_entries(vec![(
        "k2".into(),
        DataCipher::from_encoded(k2_hex).unwrap(),
    )])
    .unwrap();
    let store_k2 = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(k2_only));
    let decrypted_msg = store_k2.get_message(msg.id).await.unwrap().unwrap();
    assert_eq!(decrypted_msg.body, "offline-rotated-secret");
    let decrypted_att = store_k2.get_attachment(att.id).await.unwrap().unwrap();
    assert_eq!(decrypted_att.data, png);

    let raw_body: String = sqlx::query_scalar("SELECT body FROM messages WHERE id = $1")
        .bind(msg.id)
        .fetch_one(store_k2.postgres().pool())
        .await
        .unwrap();
    assert!(raw_body.starts_with("enc:v2:k2:"));
    let raw_att: Vec<u8> = sqlx::query_scalar("SELECT data FROM attachments WHERE id = $1")
        .bind(att.id)
        .fetch_one(store_k2.postgres().pool())
        .await
        .unwrap();
    assert!(raw_att.starts_with(b"MENC\x02\x02k2"));

    let audit = store_k2.run_full_audit().await.unwrap();
    assert!(
        audit.in_sync,
        "offline reencrypt audit discrepancies: {:?}",
        audit.discrepancies
    );
    store_k2.shutdown().await;
}

#[tokio::test]
async fn migrate_v8_escapes_pre_v2_plaintext_prefixes_across_postgres_and_custom_db() {
    use messenger_server::crypto::{DataCipher, DataKeyRing};
    use messenger_server::models::{ConversationKind, User, UserCredentials, utc_now_micros};
    use messenger_server::storage::custom_db::CustomDbStore;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

    // Apply ONLY pre-v8 migrations (0001..=0007) to simulate an existing production DB
    // created before PR #32.
    let mig_dir = tempfile::tempdir().expect("temp mig dir");
    for file in [
        "0001_initial.sql",
        "0002_read_cursors.sql",
        "0003_attachments.sql",
        "0004_auth_passwords.sql",
        "0005_group_chats.sql",
        "0006_group_history_visibility.sql",
        "0007_session_management.sql",
    ] {
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("migrations")
                .join(file),
            mig_dir.path().join(file),
        )
        .expect("copy pre-v8 migration");
    }

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&test_db_url)
        .await
        .expect("connect test db");
    sqlx::migrate::Migrator::new(mig_dir.path())
        .await
        .expect("load pre-v8 migrator")
        .run(&pool)
        .await
        .expect("run pre-v8 migrations");

    let now = utc_now_micros();
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    let conv_id = Uuid::new_v4();
    let pw_hash = messenger_server::crypto::hash_password(TEST_PASSWORD).unwrap();
    let mut members = vec![alice_id, bob_id];
    members.sort();
    let direct_key = format!("{}:{}", members[0], members[1]);

    // Seed users + conversation in PostgreSQL.
    for (uid, uname) in [(alice_id, "v8_alice"), (bob_id, "v8_bob")] {
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(uid)
        .bind(uname)
        .bind(&pw_hash)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO conversations (id, kind, direct_key, name, creator_id, share_history_with_new_members, last_seq, created_at)
         VALUES ($1, 'direct', $2, NULL, NULL, FALSE, 6, $3)",
    )
    .bind(conv_id)
    .bind(&direct_key)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    for uid in [alice_id, bob_id] {
        sqlx::query(
            "INSERT INTO conversation_members (conversation_id, user_id, joined_at, last_read_seq, visible_from_seq)
             VALUES ($1, $2, $3, 0, 0)",
        )
        .bind(conv_id)
        .bind(uid)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Seed 6 pre-v8 messages:
    //  1) unescaped `enc:v2:` user text (collides with v2!) -> MUST become `raw:v1:enc:v2:...`
    //  2) unescaped `enc:v3:` future namespace -> MUST become `raw:v1:enc:v3:...`
    //  3) unescaped `raw:v2:` future namespace -> MUST become `raw:v1:raw:v2:...`
    //  4) already escaped `raw:v1:enc:v1:user` -> MUST NOT be double-escaped
    //  5) genuine legacy `enc:v1:` ciphertext -> MUST NOT be escaped
    //  6) ordinary plaintext -> MUST NOT be touched
    let legacy_cipher = DataCipher::from_bytes([0x77; 32]);
    let msg_ids: [Uuid; 6] = std::array::from_fn(|_| Uuid::new_v4());
    let valid_v1_ct = legacy_cipher
        .encrypt_message_body(msg_ids[4], conv_id, "real-v1-secret")
        .unwrap();
    let pre_v8_bodies = [
        "enc:v2:k1:literal-user-text".to_string(),
        "enc:v3:future-format-text".to_string(),
        "raw:v2:future-raw-text".to_string(),
        "raw:v1:enc:v1:already-escaped".to_string(),
        valid_v1_ct.clone(),
        "ordinary message".to_string(),
    ];

    let mut seeded_msgs = Vec::new();
    for (idx, (&mid, body)) in msg_ids.iter().zip(pre_v8_bodies.iter()).enumerate() {
        let seq = (idx + 1) as i64;
        let created_at = now + time::Duration::seconds(seq);
        sqlx::query(
            "INSERT INTO messages (id, conversation_id, seq, sender_id, recipient_id, content_type, body, attachment_id, created_at, delivered_at)
             VALUES ($1, $2, $3, $4, $5, 'text/plain', $6, NULL, $7, NULL)",
        )
        .bind(mid)
        .bind(conv_id)
        .bind(seq)
        .bind(alice_id)
        .bind(Some(bob_id))
        .bind(body)
        .bind(created_at)
        .execute(&pool)
        .await
        .unwrap();
        seeded_msgs.push(Message {
            id: mid,
            conversation_id: conv_id,
            seq,
            sender_id: alice_id,
            recipient_id: Some(bob_id),
            content_type: "text/plain".into(),
            body: body.clone(),
            attachment: None,
            created_at,
            delivered_at: None,
        });
    }
    pool.close().await;

    // Seed identical pre-v8 custom db (with v4/v7 already migrated, but NOT v8).
    let db_dir = tempfile::tempdir().expect("temp db dir");
    let custom_db_path = db_dir.path().join("pre_v8_custom.db");
    {
        let custom = CustomDbStore::open(&custom_db_path).unwrap();
        for (uid, uname) in [(alice_id, "v8_alice"), (bob_id, "v8_bob")] {
            custom
                .put_user_credentials(UserCredentials {
                    user: User {
                        id: uid,
                        username: uname.into(),
                        created_at: now,
                    },
                    password_hash: Some(pw_hash.clone()),
                })
                .await
                .unwrap();
        }
        custom
            .put_conversation(Conversation {
                id: conv_id,
                kind: ConversationKind::Direct,
                direct_key: Some(direct_key),
                name: None,
                creator_id: None,
                share_history_with_new_members: false,
                current_e2ee_epoch: 0,
                members,
                last_seq: 6,
                created_at: now,
            })
            .await
            .unwrap();
        for msg in &seeded_msgs {
            custom.put_message(msg.clone()).await.unwrap();
        }
        custom.purge_sessions_for_migration_v4().await.unwrap();
        custom.sync_sessions_for_migration_v7(vec![]).await.unwrap();
        custom.shutdown().await;
    }

    // Upgrade via MirroredStore::migrate() with key_ring disabled first.
    let store_plain = open_store(&test_db_url, &custom_db_path).await;
    assert!(!store_plain.custom_db().is_body_v8_migrated().await.unwrap());
    store_plain.migrate().await.unwrap();
    assert!(store_plain.custom_db().is_body_v8_migrated().await.unwrap());

    // Verify exact raw stored values in both PG and db-engine.
    let expected_raw = [
        "raw:v1:enc:v2:k1:literal-user-text",
        "raw:v1:enc:v3:future-format-text",
        "raw:v1:raw:v2:future-raw-text",
        "raw:v1:enc:v1:already-escaped",
        valid_v1_ct.as_str(),
        "ordinary message",
    ];
    for (&mid, &exp_raw) in msg_ids.iter().zip(expected_raw.iter()) {
        let pg_raw: String = sqlx::query_scalar("SELECT body FROM messages WHERE id = $1")
            .bind(mid)
            .fetch_one(store_plain.postgres().pool())
            .await
            .unwrap();
        let custom_raw = store_plain
            .custom_db()
            .get_message(mid)
            .await
            .unwrap()
            .unwrap()
            .body;
        assert_eq!(pg_raw, exp_raw);
        assert_eq!(custom_raw, exp_raw);
    }

    // Pre-v8 `enc:v2:`, `enc:v3:`, `raw:v2:`, `raw:v1:`, and ordinary plaintext rows
    // all read cleanly with ZERO errors even when encryption is disabled!
    assert_eq!(
        store_plain.get_message(msg_ids[0]).await.unwrap().unwrap().body,
        "enc:v2:k1:literal-user-text"
    );
    assert_eq!(
        store_plain.get_message(msg_ids[1]).await.unwrap().unwrap().body,
        "enc:v3:future-format-text"
    );
    assert_eq!(
        store_plain.get_message(msg_ids[2]).await.unwrap().unwrap().body,
        "raw:v2:future-raw-text"
    );
    assert_eq!(
        store_plain.get_message(msg_ids[3]).await.unwrap().unwrap().body,
        "enc:v1:already-escaped"
    );
    assert_eq!(
        store_plain.get_message(msg_ids[5]).await.unwrap().unwrap().body,
        "ordinary message"
    );

    // Calling migrate() again is idempotent.
    store_plain.migrate().await.unwrap();
    store_plain.shutdown().await;

    // Reopen with dual key ring (k2 active, v1 legacy): all 6 rows read cleanly, rotate cleanly,
    // and pass run_full_audit() with zero discrepancies!
    let new_cipher = DataCipher::from_bytes([0x88; 32]);
    let ring = DataKeyRing::from_entries(vec![
        ("k2".into(), new_cipher),
        ("v1".into(), legacy_cipher),
    ])
    .unwrap();
    let store_enc = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(ring));

    let msgs = store_enc
        .list_messages_for_user(conv_id, bob_id, 0, 20)
        .await
        .unwrap();
    let actual_bodies: Vec<&str> = msgs.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(
        actual_bodies,
        vec![
            "enc:v2:k1:literal-user-text",
            "enc:v3:future-format-text",
            "raw:v2:future-raw-text",
            "enc:v1:already-escaped",
            "real-v1-secret",
            "ordinary message",
        ]
    );

    let report = store_enc.reencrypt_at_rest_batch(100, 10).await.unwrap();
    assert!(report.done);
    assert_eq!(report.messages_reencrypted, 6);

    let audit = store_enc.run_full_audit().await.unwrap();
    assert!(
        audit.in_sync,
        "post-v8 upgrade and rotation audit discrepancies: {:?}",
        audit.discrepancies
    );
    store_enc.shutdown().await;
}

#[tokio::test]
async fn reencrypt_integrity_cas_audit_message_decrypt_and_readonly_probe() {
    use messenger_server::crypto::{DataCipher, DataKeyRing};
    use messenger_server::models::AttachmentMeta;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;

    let tempdir = tempfile::tempdir().unwrap();
    let custom_db_path = tempdir.path().join("edge_cases.db");

    let k1_cipher = DataCipher::from_bytes([0xA1; 32]);
    let k2_cipher = DataCipher::from_bytes([0xB2; 32]);
    let k1_ring = DataKeyRing::from_entries(vec![("k1".into(), k1_cipher.clone())]).unwrap();

    let store_k1 = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(k1_ring));
    store_k1.migrate().await.unwrap();
    let state_k1 = AppState::with_admin_token(store_k1.clone(), Some(ADMIN_TOKEN.into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(state_k1).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &base_url, "edge_alice").await;
    let _bob = register_user(&client, &base_url, "edge_bob").await;
    let conv: Conversation = client
        .post(format!("{base_url}/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "edge_bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg: Message = client
        .post(format!("{base_url}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": "edge-secret-text" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"EDGE-CASE-PNG-BYTES");
    let att: AttachmentMeta = client
        .post(format!("{base_url}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "edge.png")
        .body(png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    task.abort();

    // 1. Direct CAS guard checks (kills M14): mismatched expected body / sha256 MUST return Ok(false)
    //    and leave PostgreSQL untouched.
    let orig_pg_body: String = sqlx::query_scalar("SELECT body FROM messages WHERE id = $1")
        .bind(msg.id)
        .fetch_one(store_k1.postgres().pool())
        .await
        .unwrap();
    let orig_pg_att: Vec<u8> = sqlx::query_scalar("SELECT data FROM attachments WHERE id = $1")
        .bind(att.id)
        .fetch_one(store_k1.postgres().pool())
        .await
        .unwrap();

    let msg_cas_updated = store_k1
        .postgres()
        .update_message_body_if_matches(msg.id, "stale-non-matching-body", "should-not-write")
        .await
        .unwrap();
    assert!(!msg_cas_updated, "message CAS guard must reject stale expected body");
    let after_cas_body: String = sqlx::query_scalar("SELECT body FROM messages WHERE id = $1")
        .bind(msg.id)
        .fetch_one(store_k1.postgres().pool())
        .await
        .unwrap();
    assert_eq!(after_cas_body, orig_pg_body);

    let att_cas_updated = store_k1
        .postgres()
        .update_attachment_data_if_sha256_matches(att.id, &[0xFF; 32], b"should-not-write")
        .await
        .unwrap();
    assert!(!att_cas_updated, "attachment CAS guard must reject stale expected sha256");
    let after_cas_att: Vec<u8> = sqlx::query_scalar("SELECT data FROM attachments WHERE id = $1")
        .bind(att.id)
        .fetch_one(store_k1.postgres().pool())
        .await
        .unwrap();
    assert_eq!(after_cas_att, orig_pg_att);

    // 2. Read-only (0, 0) probe returns done=true without triggering compaction.
    let compactions_before = store_k1.custom_db().compactions();
    let probe = store_k1.reencrypt_at_rest_batch(0, 0).await.unwrap();
    assert!(probe.done);
    assert_eq!(probe.remaining_messages, 0);
    assert_eq!(probe.remaining_attachments, 0);
    assert_eq!(store_k1.custom_db().compactions(), compactions_before);

    // 3. Prematurely retiring k1 (opening with ONLY k2) causes run_full_audit() to report
    //    in_sync = false with a redacted message discrepancy (Finding #3).
    let k2_only_store = store_k1
        .clone()
        .with_key_ring(Some(DataKeyRing::from_entries(vec![("k2".into(), k2_cipher.clone())]).unwrap()));
    let bad_audit = k2_only_store.run_full_audit().await.unwrap();
    assert!(
        !bad_audit.in_sync,
        "audit must fail when stored message cannot be decrypted under active key ring"
    );
    let msg_disc = bad_audit
        .discrepancies
        .iter()
        .find(|d| d.entity_type == "message" && d.entity_id == msg.id.to_string())
        .expect("expected message decryption discrepancy in audit report");
    assert!(msg_disc.issue.contains("failed at-rest decryption"));
    let serialized_disc = serde_json::to_string(msg_disc).unwrap();
    assert!(!serialized_disc.contains(&orig_pg_body));
    assert!(!serialized_disc.contains("edge-secret-text"));

    // 4. Corrupt attachment sha256 metadata -> reencrypt_at_rest_batch MUST fail closed (kills M13)
    //    without overwriting PostgreSQL or db-engine bytes.
    sqlx::query("UPDATE attachments SET sha256 = $2 WHERE id = $1")
        .bind(att.id)
        .bind("0000000000000000000000000000000000000000000000000000000000000000")
        .execute(store_k1.postgres().pool())
        .await
        .unwrap();

    let dual_store = store_k1.clone().with_key_ring(Some(
        DataKeyRing::from_entries(vec![
            ("k2".into(), k2_cipher),
            ("k1".into(), k1_cipher),
        ])
        .unwrap(),
    ));
    let corrupt_report = dual_store
        .reencrypt_at_rest_batch(0, 10)
        .await
        .expect("corrupted attachment sha256 should be quarantined without aborting batch");
    assert_eq!(corrupt_report.attachments_reencrypted, 0);
    assert_eq!(corrupt_report.skipped_attachments, 1);
    assert!(!corrupt_report.done, "done must stay false while corrupt rows are skipped");
    let unchanged_pg_att: Vec<u8> = sqlx::query_scalar("SELECT data FROM attachments WHERE id = $1")
        .bind(att.id)
        .fetch_one(dual_store.postgres().pool())
        .await
        .unwrap();
    assert_eq!(unchanged_pg_att, orig_pg_att);
    let unchanged_custom_att = dual_store
        .custom_db()
        .get_attachment(att.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged_custom_att.data, orig_pg_att);

    store_k1.shutdown().await;
}

#[tokio::test]
async fn reencrypt_heals_custom_db_mirror_drift_and_probe_detects_lag() {
    use messenger_server::crypto::{DataCipher, DataKeyRing};
    use messenger_server::models::AttachmentMeta;

    let isolated = create_isolated_pg_db().await;
    let test_db_url = isolated.db_url;
    let _db_guard = isolated.guard;
    let db_dir = tempfile::tempdir().expect("temp db dir");
    let custom_db_path = db_dir.path().join("drift_heal.db");

    let k1_cipher = DataCipher::from_bytes([0x61; 32]);
    let k2_cipher = DataCipher::from_bytes([0x72; 32]);

    let ring_k1 = DataKeyRing::from_entries(vec![("k1".into(), k1_cipher.clone())]).unwrap();
    let store_k1 = open_store(&test_db_url, &custom_db_path)
        .await
        .with_key_ring(Some(ring_k1));
    store_k1.migrate().await.unwrap();

    let state_k1 = AppState::with_admin_token(store_k1.clone(), Some(ADMIN_TOKEN.into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(state_k1).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &base_url, "drift_alice").await;
    let _bob = register_user(&client, &base_url, "drift_bob").await;

    let conv: Conversation = client
        .post(format!("{base_url}/api/v1/conversations/direct"))
        .bearer_auth(&alice.token)
        .json(&json!({ "peer_username": "drift_bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let msg: Message = client
        .post(format!("{base_url}/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({ "conversation_id": conv.id, "body": "drift-heal-secret-msg" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"DRIFT-HEAL-PNG-BYTES");
    let att: AttachmentMeta = client
        .post(format!("{base_url}/api/v1/conversations/{}/images", conv.id))
        .bearer_auth(&alice.token)
        .header("Content-Type", "image/png")
        .header("X-Filename", "drift.png")
        .body(png.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    task.abort();

    // Simulate a crash between PostgreSQL CAS commit and db-engine mirror write:
    // rotate both rows ONLY in PostgreSQL under k2, leaving db-engine on k1.
    let ring_k2_k1 = DataKeyRing::from_entries(vec![
        ("k2".into(), k2_cipher.clone()),
        ("k1".into(), k1_cipher),
    ])
    .unwrap();
    let k2_msg_body = ring_k2_k1
        .encrypt_message_body(msg.id, conv.id, "drift-heal-secret-msg")
        .unwrap();
    let k2_att_bytes = ring_k2_k1
        .encrypt_attachment_bytes(att.id, conv.id, &png)
        .unwrap();
    sqlx::query("UPDATE messages SET body = $2 WHERE id = $1")
        .bind(msg.id)
        .bind(&k2_msg_body)
        .execute(store_k1.postgres().pool())
        .await
        .unwrap();
    sqlx::query("UPDATE attachments SET data = $2 WHERE id = $1")
        .bind(att.id)
        .bind(&k2_att_bytes)
        .execute(store_k1.postgres().pool())
        .await
        .unwrap();

    let dual_store = store_k1.clone().with_key_ring(Some(ring_k2_k1));

    // PostgreSQL has 0 unrotated rows, but db-engine still lags by 1 message + 1 attachment.
    // The (0, 0) probe MUST detect the custom_db lag and report done == false.
    let probe_before = dual_store.reencrypt_at_rest_batch(0, 0).await.unwrap();
    assert!(!probe_before.done, "probe must not report done while custom_db lags");
    assert_eq!(probe_before.remaining_messages, 1);
    assert_eq!(probe_before.remaining_attachments, 1);

    // Running a batch heals both rows in db-engine, compacts, and restores full parity.
    let compactions_before = dual_store.custom_db().compactions();
    let heal_report = dual_store.reencrypt_at_rest_batch(10, 10).await.unwrap();
    assert_eq!(heal_report.messages_reencrypted, 1);
    assert_eq!(heal_report.attachments_reencrypted, 1);
    assert_eq!(heal_report.healed_messages, 1);
    assert_eq!(heal_report.healed_attachments, 1);
    assert_eq!(heal_report.remaining_messages, 0);
    assert_eq!(heal_report.remaining_attachments, 0);
    assert!(heal_report.done);
    let compactions_after_heal = dual_store.custom_db().compactions();
    assert!(
        compactions_after_heal > compactions_before,
        "healing final custom_db lag must trigger compaction"
    );

    // Calling reencrypt again when already done MUST NOT trigger another compaction.
    let noop_report = dual_store.reencrypt_at_rest_batch(10, 10).await.unwrap();
    assert!(noop_report.done);
    assert_eq!(noop_report.messages_reencrypted, 0);
    assert_eq!(noop_report.attachments_reencrypted, 0);
    assert_eq!(
        dual_store.custom_db().compactions(),
        compactions_after_heal,
        "no-op reencrypt after done must not trigger redundant compaction"
    );

    let audit = dual_store.run_full_audit().await.unwrap();
    assert!(
        audit.in_sync,
        "audit must be 100% in sync after custom_db drift heal: {:?}",
        audit.discrepancies
    );

    // Retiring k1 now succeeds cleanly with both stores decryptable under k2 only.
    let k2_only = dual_store
        .clone()
        .with_key_ring(Some(DataKeyRing::from_entries(vec![("k2".into(), k2_cipher)]).unwrap()));
    let audit_k2 = k2_only.run_full_audit().await.unwrap();
    assert!(audit_k2.in_sync, "k2-only audit failed: {:?}", audit_k2.discrepancies);
    let decrypted_att = k2_only.get_attachment(att.id).await.unwrap().unwrap();
    assert_eq!(decrypted_att.data, png);

    store_k1.shutdown().await;
}
