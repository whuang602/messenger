use super::*;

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
async fn expired_session_is_rejected_with_401() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    // Insert an already-expired session directly into both stores.
    let raw_expired = crypto::generate_session_token();
    let expired_created = utc_now_micros() - time::Duration::days(31);
    let expired_session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&raw_expired),
        user_id: alice.user.id,
        user_agent: None,
        created_at: expired_created,
        last_seen_at: expired_created,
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
async fn sessions_inventory_isolation_sorting_sanitization_and_redaction() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, sanitize_user_agent, utc_now_micros};
    use messenger_server::routes::SessionsListResponse;

    let server = TestServer::start().await;

    // 1. Register Alice with a User-Agent containing tabs/extra whitespace.
    let reg_resp = server
        .client
        .post(server.url("/api/v1/users/register"))
        .header("user-agent", "  AlphaClient/1.0\t  (Linux)  ")
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let alice_s1: AuthResponse = reg_resp.json().await.unwrap();

    // Small delay so `created_at` ordering is strictly increasing.
    tokio::time::sleep(Duration::from_millis(10)).await;

    // 2. Second Alice session via login with another User-Agent.
    let login_resp = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .header("user-agent", "BetaClient/2.0")
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let alice_s2: AuthResponse = login_resp.json().await.unwrap();

    // 3. Seed a third newest Alice session using `sanitize_user_agent` with control & BiDi chars.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let raw_s3 = crypto::generate_session_token();
    let hash_s3 = crypto::hash_session_token(&raw_s3);
    let now_s3 = utc_now_micros();
    let dirty_ua = "Gamma\x07\x00\u{202E}Spoof\u{2066}\u{2069}/3.0";
    let clean_ua = sanitize_user_agent(Some(dirty_ua));
    assert_eq!(clean_ua.as_deref(), Some("GammaSpoof/3.0"));
    let s3_id = Uuid::new_v4();
    server
        .store
        .create_session(&Session {
            id: s3_id,
            token: hash_s3.clone(),
            user_id: alice_s1.user.id,
            user_agent: clean_ua,
            created_at: now_s3,
            last_seen_at: now_s3,
            expires_at: Some(now_s3 + time::Duration::days(30)),
        })
        .await
        .unwrap();

    // 4. Register Bob to verify cross-user isolation.
    let _bob = server.register("bob").await;

    // 5. Fetch `GET /api/v1/sessions` from session 2: newest-first, only Alice's 3 sessions, accurate `is_current`.
    let resp_s2 = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_s2.status(), StatusCode::OK);
    let raw_json_s2 = resp_s2.text().await.unwrap();

    // Raw JSON must never leak raw tokens, SHA-256 token hashes, or token keys.
    let hash_s1 = crypto::hash_session_token(&alice_s1.token);
    let hash_s2 = crypto::hash_session_token(&alice_s2.token);
    for secret in [
        alice_s1.token.as_str(),
        alice_s2.token.as_str(),
        raw_s3.as_str(),
        hash_s1.as_str(),
        hash_s2.as_str(),
        hash_s3.as_str(),
        "\"token\"",
        "\"token_hash\"",
    ] {
        assert!(
            !raw_json_s2.contains(secret),
            "GET /api/v1/sessions leaked '{secret}' in payload: {raw_json_s2}"
        );
    }

    let list_s2: SessionsListResponse = serde_json::from_str(&raw_json_s2).unwrap();
    assert_eq!(list_s2.sessions.len(), 3);
    assert_eq!(list_s2.sessions[0].id, s3_id);
    assert_eq!(
        list_s2.sessions[0].user_agent.as_deref(),
        Some("GammaSpoof/3.0")
    );
    assert!(!list_s2.sessions[0].is_current);

    assert_eq!(
        list_s2.sessions[1].user_agent.as_deref(),
        Some("BetaClient/2.0")
    );
    assert!(list_s2.sessions[1].is_current);

    assert_eq!(
        list_s2.sessions[2].user_agent.as_deref(),
        Some("AlphaClient/1.0 (Linux)")
    );
    assert!(!list_s2.sessions[2].is_current);

    // Calling from session 1 flips `is_current` to session 1.
    let list_s1: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&alice_s1.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_s1.sessions.len(), 3);
    assert!(!list_s1.sessions[0].is_current);
    assert!(!list_s1.sessions[1].is_current);
    assert!(list_s1.sessions[2].is_current);

    // Debug formatting of `Session` must never leak token hashes.
    let pg_s1 = server
        .store
        .postgres()
        .get_session(&hash_s1)
        .await
        .unwrap()
        .unwrap();
    let dbg_s1 = format!("{pg_s1:?}");
    assert!(!dbg_s1.contains(&hash_s1));
    assert!(dbg_s1.contains("[REDACTED]"));

    // Verify 100% parity before tampering.
    let clean_audit = server.audit().await;
    assert!(
        clean_audit.in_sync,
        "audit must be in sync: {:?}",
        clean_audit.discrepancies
    );

    // 6. Induce a session discrepancy in db-engine and verify neither `/api/v1/storage/validation`
    //    nor `/api/v1/storage/audit` leaks full token hashes or raw tokens!
    let mut drifted = pg_s1.clone();
    drifted.user_agent = Some("TamperedInCustomDb/9.9".into());
    server.store.custom_db().put_session(drifted).await.unwrap();

    // Trigger shadow read mismatch via `GET /api/v1/sessions`.
    let _ = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&alice_s1.token)
        .send()
        .await
        .unwrap();

    let validation_raw = server.stats_text().await;
    let audit_raw = server.audit_text().await;
    for secret in [
        alice_s1.token.as_str(),
        alice_s2.token.as_str(),
        raw_s3.as_str(),
        hash_s1.as_str(),
        hash_s2.as_str(),
        hash_s3.as_str(),
    ] {
        assert!(
            !validation_raw.contains(secret),
            "validation telemetry leaked secret: {validation_raw}"
        );
        assert!(
            !audit_raw.contains(secret),
            "audit report leaked secret: {audit_raw}"
        );
    }
    let drift_audit: AuditReport = serde_json::from_str(&audit_raw).unwrap();
    assert!(!drift_audit.in_sync, "tampered session must be detected by audit");
}

#[tokio::test]
async fn session_revoke_by_id_enforces_idor_closes_ws_and_invalidates_tickets() {
    use messenger_server::crypto;
    use messenger_server::routes::SessionsListResponse;

    let server = TestServer::start().await;
    let alice_s1 = server.register("alice").await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let alice_s2 = server.login("alice").await;
    let bob = server.register("bob").await;

    let alice_sessions: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_sessions.sessions.len(), 2);
    let s2_id = alice_sessions
        .sessions
        .iter()
        .find(|s| s.is_current)
        .unwrap()
        .id;
    let s1_id = alice_sessions
        .sessions
        .iter()
        .find(|s| !s.is_current)
        .unwrap()
        .id;

    let bob_sessions: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_session_id = bob_sessions.sessions[0].id;

    // Open WebSockets for all three sessions and mint unconsumed WS tickets for Alice's sessions.
    let mut ws_a1 = server.connect_ws(&alice_s1.token).await;
    let mut ws_a2 = server.connect_ws(&alice_s2.token).await;
    let mut ws_bob = server.connect_ws(&bob.token).await;
    let ticket_a1 = mint_ws_ticket(&server, &alice_s1.token).await;
    let ticket_a2 = mint_ws_ticket(&server, &alice_s2.token).await;

    // IDOR check: Alice cannot revoke Bob's session (must return 404, not leak existence).
    let idor = server
        .client
        .delete(server.url(&format!("/api/v1/sessions/{bob_session_id}")))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(idor.status(), StatusCode::NOT_FOUND);

    // Random unknown session ID also returns 404.
    let unknown = server
        .client
        .delete(server.url(&format!("/api/v1/sessions/{}", Uuid::new_v4())))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    // Bob's session and WS remain intact.
    assert_ws_alive(&mut ws_bob).await;

    // Alice revokes her older session (s1) from s2.
    let revoke_s1 = server
        .client
        .delete(server.url(&format!("/api/v1/sessions/{s1_id}")))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_s1.status(), StatusCode::OK);
    assert!(
        find_session_set_cookie_header(revoke_s1.headers()).is_none(),
        "revoking another session must not clear caller's own cookie"
    );
    let revoke_s1_body: messenger_server::routes::RevokeSessionResponse =
        revoke_s1.json().await.unwrap();
    assert!(!revoke_s1_body.revoked_current);

    // s1 is gone from BOTH Postgres and db-engine.
    let hash_s1 = crypto::hash_session_token(&alice_s1.token);
    assert!(
        server
            .store
            .postgres()
            .get_session(&hash_s1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        server
            .store
            .custom_db()
            .get_session(hash_s1)
            .await
            .unwrap()
            .is_none()
    );

    // s1's WebSocket immediately closes, its unconsumed WS ticket fails with 401, and HTTP returns 401.
    expect_ws_closed(&mut ws_a1).await;
    assert_ws_ticket_rejected_401(&server, &ticket_a1).await;
    let s1_me = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice_s1.token)
        .send()
        .await
        .unwrap();
    assert_eq!(s1_me.status(), StatusCode::UNAUTHORIZED);

    // s2's WebSocket and unconsumed WS ticket remain alive and usable!
    assert_ws_alive(&mut ws_a2).await;
    let (mut ws_a2_from_ticket, _) =
        connect_async(format!("{}?ticket={ticket_a2}", server.ws_url))
            .await
            .expect("unrevoked session ticket must still connect");
    assert!(matches!(
        next_ws_frame(&mut ws_a2_from_ticket).await,
        ServerWsMessage::Connected { .. }
    ));

    // Revoking caller's OWN current session (s2) clears the cookie and closes both s2 WebSockets.
    let revoke_s2 = server
        .client
        .delete(server.url(&format!("/api/v1/sessions/{s2_id}")))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_s2.status(), StatusCode::OK);
    let clear_cookie = find_session_set_cookie_header(revoke_s2.headers())
        .expect("revoking current session must clear cookie");
    assert!(clear_cookie.contains("Max-Age=0"), "got {clear_cookie}");
    let revoke_s2_body: messenger_server::routes::RevokeSessionResponse =
        revoke_s2.json().await.unwrap();
    assert!(revoke_s2_body.revoked_current);

    expect_ws_closed(&mut ws_a2).await;
    expect_ws_closed(&mut ws_a2_from_ticket).await;
    let s2_me = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice_s2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(s2_me.status(), StatusCode::UNAUTHORIZED);

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
    let _ = ws_bob.close(None).await;
}

#[tokio::test]
async fn logout_all_supports_keep_current_and_full_revocation() {
    use messenger_server::crypto;
    use messenger_server::routes::{LogoutAllResponse, SessionsListResponse};

    let server = TestServer::start().await;
    let s1 = server.register("alice").await;
    let s2 = server.login("alice").await;
    let s3 = server.login("alice").await;
    let bob = server.register("bob").await;

    let mut ws1 = server.connect_ws(&s1.token).await;
    let mut ws2 = server.connect_ws(&s2.token).await;
    let mut ws3 = server.connect_ws(&s3.token).await;
    let mut ws_bob = server.connect_ws(&bob.token).await;

    let ticket1 = mint_ws_ticket(&server, &s1.token).await;
    let ticket2 = mint_ws_ticket(&server, &s2.token).await;
    let ticket3 = mint_ws_ticket(&server, &s3.token).await;

    // 1. `keep_current: true` keeps s1 alive and drops s2 + s3 + their WebSockets & tickets.
    let keep_resp = server
        .client
        .post(server.url("/api/v1/auth/logout-all"))
        .bearer_auth(&s1.token)
        .json(&json!({ "keep_current": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(keep_resp.status(), StatusCode::OK);
    assert!(
        find_session_set_cookie_header(keep_resp.headers()).is_none(),
        "keep_current: true must not clear session cookie"
    );
    let keep_body: LogoutAllResponse = keep_resp.json().await.unwrap();
    assert_eq!(keep_body.revoked_sessions, 2);

    expect_ws_closed(&mut ws2).await;
    expect_ws_closed(&mut ws3).await;
    assert_ws_ticket_rejected_401(&server, &ticket2).await;
    assert_ws_ticket_rejected_401(&server, &ticket3).await;

    for dead_tok in [&s2.token, &s3.token] {
        let r = server
            .client
            .get(server.url("/api/v1/users/me"))
            .bearer_auth(dead_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // s1 stays alive across HTTP, existing WS, and its unconsumed WS ticket.
    assert_ws_alive(&mut ws1).await;
    let (mut ws1_ticket, _) = connect_async(format!("{}?ticket={ticket1}", server.ws_url))
        .await
        .expect("kept session ticket must remain valid");
    assert!(matches!(
        next_ws_frame(&mut ws1_ticket).await,
        ServerWsMessage::Connected { .. }
    ));

    let remaining: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&s1.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(remaining.sessions.len(), 1);
    assert!(remaining.sessions[0].is_current);
    assert_ws_alive(&mut ws_bob).await;

    // 2. Add another session (s4) then call `keep_current: false` to drop everything + clear cookie.
    let s4 = server.login("alice").await;
    let mut ws4 = server.connect_ws(&s4.token).await;
    let ticket4 = mint_ws_ticket(&server, &s4.token).await;

    let drop_all_resp = server
        .client
        .post(server.url("/api/v1/auth/logout-all"))
        .bearer_auth(&s1.token)
        .json(&json!({ "keep_current": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(drop_all_resp.status(), StatusCode::OK);
    let clear_cookie = find_session_set_cookie_header(drop_all_resp.headers())
        .expect("keep_current: false must clear session cookie");
    assert!(clear_cookie.contains("Max-Age=0"), "got {clear_cookie}");
    let drop_body: LogoutAllResponse = drop_all_resp.json().await.unwrap();
    assert_eq!(drop_body.revoked_sessions, 2);

    expect_ws_closed(&mut ws1).await;
    expect_ws_closed(&mut ws1_ticket).await;
    expect_ws_closed(&mut ws4).await;
    assert_ws_ticket_rejected_401(&server, &ticket4).await;

    let hash_s1 = crypto::hash_session_token(&s1.token);
    assert!(
        server
            .store
            .postgres()
            .get_session(&hash_s1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        server
            .store
            .custom_db()
            .get_session(hash_s1)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        server
            .client
            .get(server.url("/api/v1/users/me"))
            .bearer_auth(&s1.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Bob is completely unaffected.
    assert_ws_alive(&mut ws_bob).await;
    let _ = ws_bob.close(None).await;

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn sliding_idle_expiry_throttled_touch_and_startup_sweep_parity() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};
    use messenger_server::routes::SessionsListResponse;

    let server = TestServer::start_with_state(Some(ADMIN_TOKEN), |state| {
        state
            .with_session_idle_ttl_days(7)
            .with_session_touch_interval(time::Duration::milliseconds(200))
    })
    .await;

    let alice = server.register("alice").await;
    let alice_hash = crypto::hash_session_token(&alice.token);

    let initial_pg = server
        .store
        .postgres()
        .get_session(&alice_hash)
        .await
        .unwrap()
        .unwrap();
    let initial_last_seen = initial_pg.last_seen_at;

    // Immediate request within `session_touch_interval` (200ms) must NOT bump `last_seen_at`.
    let r1 = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let after_throttled = server
        .store
        .postgres()
        .get_session(&alice_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_throttled.last_seen_at, initial_last_seen,
        "touch must be throttled within session_touch_interval"
    );

    // Wait past `session_touch_interval` and verify `last_seen_at` advances in BOTH Postgres & db-engine.
    tokio::time::sleep(Duration::from_millis(260)).await;
    let r2 = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let touched_pg = server
        .store
        .postgres()
        .get_session(&alice_hash)
        .await
        .unwrap()
        .unwrap();
    let touched_custom = server
        .store
        .custom_db()
        .get_session(alice_hash.clone())
        .await
        .unwrap()
        .unwrap();
    assert!(
        touched_pg.last_seen_at > initial_last_seen,
        "active session must advance last_seen_at after interval elapses"
    );
    assert_eq!(
        touched_pg.last_seen_at, touched_custom.last_seen_at,
        "last_seen_at must stay identical in Postgres and db-engine"
    );

    // 1. Stale idle session (valid absolute expires_at, but last_seen_at > 7 days ago) is hidden
    //    from `GET /api/v1/sessions` and rejected with 401 on HTTP.
    let now = utc_now_micros();
    let raw_idle_http = crypto::generate_session_token();
    let hash_idle_http = crypto::hash_session_token(&raw_idle_http);
    server
        .store
        .create_session(&Session {
            id: Uuid::new_v4(),
            token: hash_idle_http.clone(),
            user_id: alice.user.id,
            user_agent: Some("StaleHttp/1.0".into()),
            created_at: now - time::Duration::days(10),
            last_seen_at: now - time::Duration::days(8),
            expires_at: Some(now + time::Duration::days(20)),
        })
        .await
        .unwrap();

    let visible: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        visible.sessions.len(),
        1,
        "idle-expired session must be filtered from GET /api/v1/sessions"
    );

    let stale_http = server
        .client
        .get(server.url("/api/v1/users/me"))
        .bearer_auth(&raw_idle_http)
        .send()
        .await
        .unwrap();
    assert_eq!(stale_http.status(), StatusCode::UNAUTHORIZED);
    assert!(
        server
            .store
            .postgres()
            .get_session(&hash_idle_http)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        server
            .store
            .custom_db()
            .get_session(hash_idle_http)
            .await
            .unwrap()
            .is_none()
    );

    // 2. Stale idle session is rejected on WebSocket bearer auth.
    let raw_idle_ws = crypto::generate_session_token();
    let hash_idle_ws = crypto::hash_session_token(&raw_idle_ws);
    server
        .store
        .create_session(&Session {
            id: Uuid::new_v4(),
            token: hash_idle_ws.clone(),
            user_id: alice.user.id,
            user_agent: Some("StaleWs/1.0".into()),
            created_at: now - time::Duration::days(10),
            last_seen_at: now - time::Duration::days(8),
            expires_at: Some(now + time::Duration::days(20)),
        })
        .await
        .unwrap();
    let ws_err = connect_async(ws_bearer_request(&server.ws_url, &raw_idle_ws))
        .await
        .expect_err("idle-expired session must be rejected on WS bearer auth");
    match ws_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 on idle WS connect, got {other:?}"),
    }

    // 3. Stale idle session is also rejected when consuming an already-minted WS ticket.
    let temp_login = server.login("alice").await;
    let temp_hash = crypto::hash_session_token(&temp_login.token);
    let temp_ticket = mint_ws_ticket(&server, &temp_login.token).await;
    let backdated = now - time::Duration::days(8);
    // Backdate `last_seen_at` in both Postgres and db-engine directly.
    let pg_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&server.db_url)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET last_seen_at = $2 WHERE token = $1")
        .bind(&temp_hash)
        .bind(backdated)
        .execute(&pg_pool)
        .await
        .unwrap();
    pg_pool.close().await;
    let mut custom_temp = server
        .store
        .custom_db()
        .get_session(temp_hash.clone())
        .await
        .unwrap()
        .unwrap();
    custom_temp.last_seen_at = backdated;
    server.store.custom_db().put_session(custom_temp).await.unwrap();

    assert_ws_ticket_rejected_401(&server, &temp_ticket).await;

    // 4. Startup `migrate()` sweep removes both idle-expired and absolute-expired sessions from
    //    both Postgres and db-engine while keeping Alice's active session intact.
    let raw_sweep_idle = crypto::generate_session_token();
    let hash_sweep_idle = crypto::hash_session_token(&raw_sweep_idle);
    let raw_sweep_abs = crypto::generate_session_token();
    let hash_sweep_abs = crypto::hash_session_token(&raw_sweep_abs);
    server
        .store
        .create_session(&Session {
            id: Uuid::new_v4(),
            token: hash_sweep_idle.clone(),
            user_id: alice.user.id,
            user_agent: None,
            created_at: now - time::Duration::days(10),
            last_seen_at: now - time::Duration::days(8),
            expires_at: Some(now + time::Duration::days(20)),
        })
        .await
        .unwrap();
    server
        .store
        .create_session(&Session {
            id: Uuid::new_v4(),
            token: hash_sweep_abs.clone(),
            user_id: alice.user.id,
            user_agent: None,
            created_at: now - time::Duration::days(31),
            last_seen_at: now,
            expires_at: Some(now - time::Duration::minutes(1)),
        })
        .await
        .unwrap();

    server.store.migrate().await.unwrap();

    for swept_hash in [&hash_sweep_idle, &hash_sweep_abs] {
        assert!(
            server
                .store
                .postgres()
                .get_session(swept_hash)
                .await
                .unwrap()
                .is_none(),
            "migrate() must sweep expired session from Postgres"
        );
        assert!(
            server
                .store
                .custom_db()
                .get_session(swept_hash.clone())
                .await
                .unwrap()
                .is_none(),
            "migrate() must sweep expired session from db-engine"
        );
    }
    assert!(
        server
            .store
            .postgres()
            .get_session(&alice_hash)
            .await
            .unwrap()
            .is_some(),
        "active session must survive migrate() sweep"
    );

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0, "write errors: {stats:?}");
    assert_eq!(stats.read_mismatches, 0, "read mismatches: {stats:?}");
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn change_password_rate_limit_rotation_logout_everywhere_and_audit_parity() {
    use messenger_server::crypto;
    use messenger_server::routes::{ChangePasswordResponse, SessionsListResponse};

    let server = TestServer::start().await;
    let alice_s1 = server.register("alice").await;
    let alice_s2 = server.login("alice").await;
    let bob = server.register("bob").await;

    // 1. Wrong `current_password` returns 403 (`invalid_current_password`) and hits the login rate limiter (429 on 11th attempt).
    for i in 0..10 {
        let bad = server
            .client
            .post(server.url("/api/v1/auth/change-password"))
            .bearer_auth(&bob.token)
            .json(&json!({
                "current_password": "wrong-current-password",
                "new_password": "new-secure-password-456",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN, "attempt {i}");
        let bad_body: Value = bad.json().await.unwrap();
        assert_eq!(
            bad_body["error"]["code"], "invalid_current_password",
            "attempt {i}: {bad_body}"
        );
    }
    let throttled = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .bearer_auth(&bob.token)
        .json(&json!({
            "current_password": TEST_PASSWORD,
            "new_password": "new-secure-password-456",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Valid password change with `keep_current_session: true` (default) rotates current session,
    //    invalidates old sessions + WSs + tickets, and updates Argon2id hash in both DBs.
    let mut ws_a1 = server.connect_ws(&alice_s1.token).await;
    let mut ws_a2 = server.connect_ws(&alice_s2.token).await;
    let ticket_a1 = mint_ws_ticket(&server, &alice_s1.token).await;
    let ticket_a2 = mint_ws_ticket(&server, &alice_s2.token).await;

    let new_pw_1 = "rotated-password-step-1";
    let cp1_resp = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .bearer_auth(&alice_s1.token)
        .header("user-agent", "RotatedClient/1.0")
        .json(&json!({
            "current_password": TEST_PASSWORD,
            "new_password": new_pw_1,
            "keep_current_session": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cp1_resp.status(), StatusCode::OK);
    let cp1_cookie_tok = parse_session_cookie_value(cp1_resp.headers())
        .expect("change-password rotation must set rotated session cookie");
    let cp1: ChangePasswordResponse = cp1_resp.json().await.unwrap();
    assert!(cp1.session_rotated);
    assert_eq!(cp1.revoked_sessions, 2);
    let rotated_token = cp1.token.expect("bearer mode must return rotated token");
    assert_eq!(rotated_token, cp1_cookie_tok);
    assert_ne!(rotated_token, alice_s1.token);

    // Old sessions, WSs, and unconsumed WS tickets are all immediately invalidated.
    expect_ws_closed(&mut ws_a1).await;
    expect_ws_closed(&mut ws_a2).await;
    assert_ws_ticket_rejected_401(&server, &ticket_a1).await;
    assert_ws_ticket_rejected_401(&server, &ticket_a2).await;
    for old_tok in [&alice_s1.token, &alice_s2.token] {
        assert_eq!(
            server
                .client
                .get(server.url("/api/v1/users/me"))
                .bearer_auth(old_tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // Rotated token works for HTTP and WS, and only the rotated session remains.
    let mut ws_rotated = server.connect_ws(&rotated_token).await;
    assert_ws_alive(&mut ws_rotated).await;
    let sessions_after_rotate: SessionsListResponse = server
        .client
        .get(server.url("/api/v1/sessions"))
        .bearer_auth(&rotated_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sessions_after_rotate.sessions.len(), 1);
    assert!(sessions_after_rotate.sessions[0].is_current);
    assert_eq!(
        sessions_after_rotate.sessions[0].user_agent.as_deref(),
        Some("RotatedClient/1.0")
    );

    // Argon2id password hash matches in both Postgres and db-engine; old password fails login, new succeeds.
    let pg_creds = server
        .store
        .postgres()
        .get_user_credentials_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let custom_creds = server
        .store
        .custom_db()
        .get_user_credentials_by_username("alice".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pg_creds.password_hash, custom_creds.password_hash);
    assert!(crypto::verify_password(
        new_pw_1,
        pg_creds.password_hash.as_deref().unwrap()
    ));

    let old_pw_login = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_pw_login.status(), StatusCode::UNAUTHORIZED);

    let new_pw_login = server.login_with_password("alice", new_pw_1).await;
    assert_eq!(new_pw_login.user.username, "alice");

    // 3. `X-Auth-Mode: cookie` on change-password omits `token` from JSON while rotating via Set-Cookie.
    let new_pw_2 = "rotated-password-step-2";
    let cp_cookie_resp = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .bearer_auth(&rotated_token)
        .header("x-auth-mode", "cookie")
        .json(&json!({
            "current_password": new_pw_1,
            "new_password": new_pw_2,
            "keep_current_session": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cp_cookie_resp.status(), StatusCode::OK);
    let cookie_rotated_tok = parse_session_cookie_value(cp_cookie_resp.headers())
        .expect("cookie-mode change-password must set rotated cookie");
    let cp_cookie_raw = cp_cookie_resp.text().await.unwrap();
    assert!(
        !cp_cookie_raw.contains("\"token\""),
        "X-Auth-Mode: cookie must omit token from JSON: {cp_cookie_raw}"
    );
    expect_ws_closed(&mut ws_rotated).await;

    // 4. `keep_current_session: false` logs out everywhere, clears cookie, and closes live WS.
    let mut ws_cookie_rotated = server.connect_ws(&cookie_rotated_tok).await;
    let new_pw_3 = "rotated-password-step-3";
    let cp_logout_all = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .bearer_auth(&cookie_rotated_tok)
        .json(&json!({
            "current_password": new_pw_2,
            "new_password": new_pw_3,
            "keep_current_session": false,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cp_logout_all.status(), StatusCode::OK);
    let clear_cookie = find_session_set_cookie_header(cp_logout_all.headers())
        .expect("keep_current_session: false must clear cookie");
    assert!(clear_cookie.contains("Max-Age=0"), "got {clear_cookie}");
    let cp3: ChangePasswordResponse = cp_logout_all.json().await.unwrap();
    assert!(!cp3.session_rotated);
    assert!(cp3.token.is_none());
    assert_eq!(cp3.revoked_sessions, 1);

    expect_ws_closed(&mut ws_cookie_rotated).await;
    assert_eq!(
        server
            .client
            .get(server.url("/api/v1/users/me"))
            .bearer_auth(&cookie_rotated_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        server
            .store
            .list_user_sessions(alice_s1.user.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Final login with `new_pw_3` succeeds and full audit stays 100% in sync.
    let final_login = server.login_with_password("alice", new_pw_3).await;
    assert_eq!(final_login.user.id, alice_s1.user.id);

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn admin_revoke_user_sessions_auth_uuid_and_at_username() {
    use messenger_server::routes::AdminRevokeSessionsResponse;

    // 1. Server without ADMIN_TOKEN returns 503 Service Unavailable.
    let disabled_server = TestServer::start_with_admin_token(None).await;
    let d_alice = disabled_server.register("alice").await;
    let disabled_resp = disabled_server
        .client
        .post(disabled_server.url(&format!(
            "/api/v1/admin/users/{}/revoke-sessions",
            d_alice.user.id
        )))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 2. Server with ADMIN_TOKEN enforces admin auth and revokes by both UUID and `@username`.
    let server = TestServer::start().await;
    let alice_s1 = server.register("alice").await;
    let alice_s2 = server.login("alice").await;
    let bob = server.register("bob").await;

    // Missing token, wrong token, and non-admin user token all return 401.
    assert_eq!(
        server
            .client
            .post(server.url(&format!(
                "/api/v1/admin/users/{}/revoke-sessions",
                alice_s1.user.id
            )))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!(
                "/api/v1/admin/users/{}/revoke-sessions",
                alice_s1.user.id
            )))
            .bearer_auth("wrong-admin-token")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .client
            .post(server.url(&format!(
                "/api/v1/admin/users/{}/revoke-sessions",
                alice_s1.user.id
            )))
            .bearer_auth(&alice_s1.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Nonexistent target returns 404.
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/admin/users/@no_such_user/revoke-sessions"))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Open two WebSockets + mint an unconsumed ticket for Alice; keep Bob online too.
    let mut ws_a1 = server.connect_ws(&alice_s1.token).await;
    let mut ws_a2 = server.connect_ws(&alice_s2.token).await;
    let mut ws_bob = server.connect_ws(&bob.token).await;
    let ticket_a = mint_ws_ticket(&server, &alice_s1.token).await;

    // Revoke Alice by UUID.
    let by_uuid: AdminRevokeSessionsResponse = server
        .client
        .post(server.url(&format!(
            "/api/v1/admin/users/{}/revoke-sessions",
            alice_s1.user.id
        )))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(by_uuid.user_id, alice_s1.user.id);
    assert_eq!(by_uuid.revoked_sessions, 2);
    assert_eq!(by_uuid.disconnected_ws, 2);

    expect_ws_closed(&mut ws_a1).await;
    expect_ws_closed(&mut ws_a2).await;
    assert_ws_ticket_rejected_401(&server, &ticket_a).await;
    assert_eq!(
        server
            .client
            .get(server.url("/api/v1/users/me"))
            .bearer_auth(&alice_s1.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        server
            .store
            .postgres()
            .list_user_sessions(alice_s1.user.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        server
            .store
            .custom_db()
            .list_user_sessions(alice_s1.user.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Bob is unaffected.
    assert_ws_alive(&mut ws_bob).await;

    // Re-login Alice twice, open WS + ticket, then revoke by `@alice`.
    let alice_s3 = server.login("alice").await;
    let _alice_s4 = server.login("alice").await;
    let mut ws_a3 = server.connect_ws(&alice_s3.token).await;
    let ticket_a3 = mint_ws_ticket(&server, &alice_s3.token).await;

    let by_handle: AdminRevokeSessionsResponse = server
        .client
        .post(server.url("/api/v1/admin/users/@alice/revoke-sessions"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(by_handle.user_id, alice_s1.user.id);
    assert_eq!(by_handle.revoked_sessions, 2);
    assert_eq!(by_handle.disconnected_ws, 1);

    expect_ws_closed(&mut ws_a3).await;
    assert_ws_ticket_rejected_401(&server, &ticket_a3).await;
    assert_eq!(
        server
            .client
            .get(server.url("/api/v1/users/me"))
            .bearer_auth(&alice_s3.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        server
            .store
            .postgres()
            .list_user_sessions(alice_s1.user.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        server
            .store
            .custom_db()
            .list_user_sessions(alice_s1.user.id)
            .await
            .unwrap()
            .is_empty()
    );

    assert_ws_alive(&mut ws_bob).await;
    let _ = ws_bob.close(None).await;

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn cookie_auth_csrf_defense_tls_secure_flag_and_cors_credentials() {
    use messenger_server::routes::{
        SESSION_COOKIE_NAME, SessionsListResponse, build_router_with_cors,
    };

    // Part 1: Default HTTP server (tls_enabled: false, wildcard CORS).
    let server = TestServer::start().await;

    // 1a. Standard register sets HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000 (no Secure over plain HTTP).
    let reg_alice = server
        .client
        .post(server.url("/api/v1/users/register"))
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_alice.status(), StatusCode::CREATED);
    let alice_set_cookie = find_session_set_cookie_header(reg_alice.headers())
        .expect("register must set session cookie");
    let alice_cookie_val = parse_session_cookie_value(reg_alice.headers()).unwrap();
    let alice: AuthResponse = reg_alice.json().await.unwrap();
    assert_eq!(
        alice_set_cookie,
        format!(
            "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000",
            alice.token
        )
    );
    assert_eq!(alice_cookie_val, alice.token);
    assert!(!alice_set_cookie.contains("; Secure"));

    // 1b. `X-Auth-Mode: cookie` on register omits `token` from JSON while setting Set-Cookie.
    let reg_bob = server
        .client
        .post(server.url("/api/v1/users/register"))
        .header("x-auth-mode", "cookie")
        .json(&json!({ "username": "bob", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_bob.status(), StatusCode::CREATED);
    let bob_cookie_1 =
        parse_session_cookie_value(reg_bob.headers()).expect("cookie-mode register sets cookie");
    let bob_reg_raw = reg_bob.text().await.unwrap();
    assert!(
        !bob_reg_raw.contains("\"token\"") && !bob_reg_raw.contains(&bob_cookie_1),
        "X-Auth-Mode: cookie must omit token from register JSON: {bob_reg_raw}"
    );
    let bob_reg_json: Value = serde_json::from_str(&bob_reg_raw).unwrap();
    let bob_id = Uuid::parse_str(bob_reg_json["user"]["id"].as_str().unwrap()).unwrap();

    // 1c. `X-Auth-Mode: cookie` on login omits `token` from JSON while setting Set-Cookie.
    let login_bob = server
        .client
        .post(server.url("/api/v1/auth/login"))
        .header("x-auth-mode", "cookie")
        .json(&json!({ "username": "bob", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_bob.status(), StatusCode::OK);
    let bob_set_cookie = find_session_set_cookie_header(login_bob.headers()).unwrap();
    assert!(
        bob_set_cookie.contains("HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000"),
        "got {bob_set_cookie}"
    );
    let bob_cookie = parse_session_cookie_value(login_bob.headers()).unwrap();
    let bob_login_raw = login_bob.text().await.unwrap();
    assert!(
        !bob_login_raw.contains("\"token\"") && !bob_login_raw.contains(&bob_cookie),
        "X-Auth-Mode: cookie must omit token from login JSON: {bob_login_raw}"
    );

    let bob_cookie_header = format!("{SESSION_COOKIE_NAME}={bob_cookie}");
    let same_origin = server.base_url.clone();

    // 1d. Cookie authenticates safe GET routes without Origin.
    let me_resp = server
        .client
        .get(server.url("/api/v1/users/me"))
        .header("cookie", &bob_cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json: Value = me_resp.json().await.unwrap();
    assert_eq!(me_json["username"], "bob");

    let sess_resp = server
        .client
        .get(server.url("/api/v1/sessions"))
        .header("cookie", &bob_cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let bob_sessions: SessionsListResponse = sess_resp.json().await.unwrap();
    assert_eq!(bob_sessions.sessions.len(), 2);
    let bob_other_session_id = bob_sessions
        .sessions
        .iter()
        .find(|s| !s.is_current)
        .unwrap()
        .id;

    // 1e. Cookie-authenticated mutating requests reject missing Origin, cross-origin Origin,
    //     Origin: null, and Sec-Fetch-Site: cross-site with 403 Forbidden.
    // Test `/api/v1/auth/ws-ticket`:
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .header("cookie", &bob_cookie_header)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .header("cookie", &bob_cookie_header)
            .header("origin", "https://evil.example")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .header("cookie", &bob_cookie_header)
            .header("origin", "null")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .header("cookie", &bob_cookie_header)
            .header("origin", &same_origin)
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Matching same-origin Origin succeeds for `/api/v1/auth/ws-ticket` and ticket connects WS!
    let ws_ticket_ok = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .header("cookie", &bob_cookie_header)
        .header("origin", &same_origin)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(ws_ticket_ok.status(), StatusCode::OK);
    let ticket_json: Value = ws_ticket_ok.json().await.unwrap();
    let cookie_ws_ticket = ticket_json["ticket"].as_str().unwrap();
    let (mut bob_ws, _) = connect_async(format!("{}?ticket={cookie_ws_ticket}", server.ws_url))
        .await
        .expect("cookie-minted ws-ticket must connect");
    assert!(matches!(
        next_ws_frame(&mut bob_ws).await,
        ServerWsMessage::Connected { .. }
    ));
    let _ = bob_ws.close(None).await;

    // Test `/api/v1/messages` (POST) with cookie CSRF checks:
    let msg_payload = json!({ "recipient_id": alice.user.id, "body": "hello via cookie" });
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .header("cookie", &bob_cookie_header)
            .json(&msg_payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .header("cookie", &bob_cookie_header)
            .header("origin", "https://attacker.invalid")
            .json(&msg_payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .header("cookie", &bob_cookie_header)
            .header("origin", &same_origin)
            .header("sec-fetch-site", "cross-site")
            .json(&msg_payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .header("cookie", &bob_cookie_header)
            .header("origin", &same_origin)
            .json(&msg_payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Test PATCH and DELETE with cookie CSRF checks:
    let group_resp = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .header("cookie", &bob_cookie_header)
        .header("origin", &same_origin)
        .json(&json!({ "name": "CookieGroup", "member_ids": [alice.user.id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(group_resp.status(), StatusCode::CREATED);
    let group: Conversation = group_resp.json().await.unwrap();

    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
            .header("cookie", &bob_cookie_header)
            .json(&json!({ "name": "BlockedPatch" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .client
            .patch(server.url(&format!("/api/v1/conversations/{}", group.id)))
            .header("cookie", &bob_cookie_header)
            .header("origin", &same_origin)
            .json(&json!({ "name": "AllowedPatch" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        server
            .client
            .delete(server.url(&format!("/api/v1/sessions/{bob_other_session_id}")))
            .header("cookie", &bob_cookie_header)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let revoke_bob_other = server
        .client
        .delete(server.url(&format!("/api/v1/sessions/{bob_other_session_id}")))
        .header("cookie", &bob_cookie_header)
        .header("origin", &same_origin)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_bob_other.status(), StatusCode::OK);
    let revoke_bob_other_body: messenger_server::routes::RevokeSessionResponse =
        revoke_bob_other.json().await.unwrap();
    assert!(!revoke_bob_other_body.revoked_current);

    // 1f. Bearer-authenticated mutating requests work WITHOUT `Origin` (CLI compatibility).
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&json!({ "recipient_id": bob_id, "body": "bearer without origin" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        server
            .client
            .post(server.url("/api/v1/auth/ws-ticket"))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 1g. Wildcard CORS (`ALLOWED_ORIGINS` unset) must NOT emit `Access-Control-Allow-Credentials`.
    let wildcard_preflight = server
        .client
        .request(reqwest::Method::OPTIONS, server.url("/api/v1/users/me"))
        .header("origin", "https://random.example")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(
        wildcard_preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    assert!(
        wildcard_preflight
            .headers()
            .get("access-control-allow-credentials")
            .is_none(),
        "wildcard CORS must never set Access-Control-Allow-Credentials"
    );

    // Part 2: Explicit `ALLOWED_ORIGINS` + `tls_enabled: true`.
    let allowed = vec!["https://app.example.com".to_string()];
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let tls_state = AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
        .with_tls_enabled(true);
    let tls_app = build_router_with_cors(tls_state, Some(&allowed));
    let tls_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            tls_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let tls_base = format!("http://{addr}");

    // 2a. `tls_enabled: true` appends `; Secure` to `Set-Cookie`.
    let tls_login = server
        .client
        .post(format!("{tls_base}/api/v1/auth/login"))
        .header("x-auth-mode", "cookie")
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(tls_login.status(), StatusCode::OK);
    let tls_set_cookie = find_session_set_cookie_header(tls_login.headers()).unwrap();
    assert!(
        tls_set_cookie.contains("; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000; Secure"),
        "tls_enabled: true must include Secure flag, got: {tls_set_cookie}"
    );
    let tls_tok = parse_session_cookie_value(tls_login.headers()).unwrap();
    let tls_cookie_hdr = format!("{SESSION_COOKIE_NAME}={tls_tok}");

    // 2b. Explicit `ALLOWED_ORIGINS` emits `Access-Control-Allow-Credentials: true` for allowed origin only.
    let allowed_preflight = server
        .client
        .request(reqwest::Method::OPTIONS, format!("{tls_base}/api/v1/users/me"))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(
        allowed_preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example.com")
    );
    assert_eq!(
        allowed_preflight
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let denied_preflight = server
        .client
        .request(reqwest::Method::OPTIONS, format!("{tls_base}/api/v1/users/me"))
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert!(
        denied_preflight
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "disallowed origin must not receive Access-Control-Allow-Origin"
    );

    // 2c. Explicitly allowlisted Origin passes cookie CSRF check while non-allowlisted Origin fails with 403.
    assert_eq!(
        server
            .client
            .post(format!("{tls_base}/api/v1/auth/ws-ticket"))
            .header("cookie", &tls_cookie_hdr)
            .header("origin", "https://app.example.com")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .client
            .post(format!("{tls_base}/api/v1/auth/ws-ticket"))
            .header("cookie", &tls_cookie_hdr)
            .header("origin", "https://evil.example")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    tls_task.abort();

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn malformed_or_duplicate_auth_headers_and_cookies_fail_closed() {
    use messenger_server::routes::{SESSION_COOKIE_NAME, WsTicketResponse};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let cookie_hdr = format!("{SESSION_COOKIE_NAME}={}", alice.token);

    // 1. Malformed or duplicate Authorization MUST fail closed (401) even with a valid session cookie.
    for bad_auth in ["Bearer", "Bearer ", "Bearer a b", "Basic deadbeef"] {
        let resp = server
            .client
            .get(server.url("/api/v1/users/me"))
            .header("authorization", bad_auth)
            .header("cookie", &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "malformed Authorization '{bad_auth}' must NOT fall back to valid Cookie"
        );
    }

    // Duplicate Authorization headers must fail closed even if both are valid Bearer tokens.
    let dup_auth_resp = server
        .client
        .get(server.url("/api/v1/users/me"))
        .header("authorization", format!("Bearer {}", alice.token))
        .header("authorization", format!("Bearer {}", alice.token))
        .header("cookie", &cookie_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(dup_auth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Duplicate messenger_session cookies (including empty duplicate) must fail closed (401).
    let dup_cookie_resp = server
        .client
        .get(server.url("/api/v1/users/me"))
        .header(
            "cookie",
            format!("{SESSION_COOKIE_NAME}=; {SESSION_COOKIE_NAME}={}", alice.token),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(dup_cookie_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Malformed Authorization on /ws MUST NOT fall back to a valid ?ticket=.
    let ticket_resp: WsTicketResponse = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .header("authorization", format!("Bearer {}", alice.token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let ws_url = format!("{}?ticket={}", server.ws_url, ticket_resp.ticket);
    let mut ws_req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        ws_url.as_str(),
    )
    .unwrap();
    ws_req
        .headers_mut()
        .insert("authorization", "Bearer".parse().unwrap());
    let ws_err = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect_err("malformed Authorization on /ws must fail closed and not consume ?ticket=");
    assert!(
        format!("{ws_err}").contains("401"),
        "expected HTTP 401 on /ws with malformed Authorization, got: {ws_err}"
    );

    // Because /ws failed closed before consuming the ticket, the ticket still works without Authorization!
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url.as_str())
        .await
        .expect("unconsumed ticket must still work cleanly without malformed Authorization");
    match next_ws_frame(&mut ws).await {
        ServerWsMessage::Connected { user } => assert_eq!(user.id, alice.user.id),
        other => panic!("expected Connected frame, got {other:?}"),
    }
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn reverse_proxy_https_origins_enforce_secure_cookies_and_block_http_downgrade_csrf() {
    use messenger_server::routes::{SESSION_COOKIE_NAME, build_router_with_cors};

    let server = TestServer::start().await;
    let _alice = server.register("alice").await;

    // Reverse-proxy TLS deployment: native tls_enabled=false, HTTPS-only ALLOWED_ORIGINS.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let allowed = vec![format!("https://127.0.0.1:{}", addr.port())];
    let proxy_state = AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
        .with_tls_enabled(false);
    assert!(!proxy_state.tls_enabled);
    let proxy_app = build_router_with_cors(proxy_state, Some(&allowed));
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            proxy_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://{addr}");

    // Login must emit `; Secure` even though native tls_enabled is false.
    let login = server
        .client
        .post(format!("{base}/api/v1/auth/login"))
        .header("x-auth-mode", "cookie")
        .json(&json!({ "username": "alice", "password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let set_cookie = find_session_set_cookie_header(login.headers()).unwrap();
    assert!(
        set_cookie.contains("; Secure"),
        "HTTPS-only ALLOWED_ORIGINS behind TLS proxy must emit Secure cookie, got: {set_cookie}"
    );
    let tok = parse_session_cookie_value(login.headers()).unwrap();
    let cookie_hdr = format!("{SESSION_COOKIE_NAME}={tok}");

    // HTTP scheme-downgrade Origin matching Host MUST be rejected (403)!
    let downgrade = server
        .client
        .post(format!("{base}/api/v1/auth/ws-ticket"))
        .header("cookie", &cookie_hdr)
        .header("origin", format!("http://127.0.0.1:{}", addr.port()))
        .header("sec-fetch-site", "same-site")
        .send()
        .await
        .unwrap();
    assert_eq!(
        downgrade.status(),
        StatusCode::FORBIDDEN,
        "HTTP scheme downgrade must not bypass HTTPS-only ALLOWED_ORIGINS"
    );

    // Legitimate HTTPS Origin succeeds.
    let ok = server
        .client
        .post(format!("{base}/api/v1/auth/ws-ticket"))
        .header("cookie", &cookie_hdr)
        .header("origin", format!("https://127.0.0.1:{}", addr.port()))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    proxy_task.abort();
}

#[tokio::test]
async fn password_change_rejects_same_password_and_closes_login_toctou() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    // 1. Same new_password == current_password rejected with 400 before Argon2id.
    let same_pw = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .header("authorization", format!("Bearer {}", alice.token))
        .json(&json!({
            "current_password": TEST_PASSWORD,
            "new_password": TEST_PASSWORD,
            "keep_current_session": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(same_pw.status(), StatusCode::BAD_REQUEST);

    // 2. Capture old password hash before changing password, simulating a login that
    //    verified the old password right before change-password committed.
    let old_creds = server
        .store
        .get_user_credentials_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let old_hash = old_creds.password_hash.unwrap();

    // Change password atomically.
    let changed = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .header("authorization", format!("Bearer {}", alice.token))
        .json(&json!({
            "current_password": TEST_PASSWORD,
            "new_password": "BrandNewSecurePassword456!",
            "keep_current_session": false,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::OK);

    // 3. Stale login attempting to mint a session using the old password hash fails (returns false).
    let now = utc_now_micros();
    let stale_session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: alice.user.id,
        user_agent: Some("StaleAttacker/1.0".into()),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };
    let inserted = server
        .store
        .create_session_if_password_hash_matches(&stale_session, &old_hash)
        .await
        .unwrap();
    assert!(
        !inserted,
        "stale login must NOT insert a session after password change"
    );
    assert!(
        server
            .store
            .get_session(&stale_session.token)
            .await
            .unwrap()
            .is_none()
    );

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn lazy_expiry_evicts_active_ws_and_32_hex_admin_revoke_and_idle_ttl_clamp_work() {
    use messenger_server::crypto;
    use messenger_server::models::utc_now_micros;
    use messenger_server::routes::AdminRevokeSessionsResponse;

    let server = TestServer::start().await;

    // 1. Clamped idle TTL does not panic or wrap even with u64::MAX.
    let clamped_state = AppState::new(server.store.clone()).with_session_idle_ttl_days(u64::MAX);
    assert_eq!(
        clamped_state.session_idle_ttl_days,
        messenger_server::config::MAX_SESSION_IDLE_TTL_DAYS
    );

    // 2. Register a 32-hex-character username (which Uuid::parse_str accepts as a simple UUID)
    //    and verify admin revoke-sessions works WITHOUT leading `@`.
    let hex_username = "0123456789abcdef0123456789abcdef";
    let hex_user = server.register(hex_username).await;
    let revoke_resp = server
        .client
        .post(server.url(&format!("/api/v1/admin/users/{hex_username}/revoke-sessions")))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let body: AdminRevokeSessionsResponse = revoke_resp.json().await.unwrap();
    assert_eq!(body.user_id, hex_user.user.id);
    assert_eq!(body.revoked_sessions, 1);

    // 3. Lazy expiry in authenticate_session immediately disconnects an active WebSocket.
    let alice = server.register("alice").await;
    let alice_hash = crypto::hash_session_token(&alice.token);
    let mut ws = server.connect_ws(&alice.token).await;

    // Backdate expires_at in both stores so the next HTTP request triggers lazy expiry.
    let expired_ts = utc_now_micros() - time::Duration::seconds(5);
    sqlx::query("UPDATE sessions SET expires_at = $2 WHERE token = $1")
        .bind(&alice_hash)
        .bind(expired_ts)
        .execute(server.store.postgres().pool())
        .await
        .unwrap();
    let mut sess = server
        .store
        .custom_db()
        .get_session(alice_hash.clone())
        .await
        .unwrap()
        .unwrap();
    sess.expires_at = Some(expired_ts);
    server.store.custom_db().put_session(sess).await.unwrap();

    let me = server
        .client
        .get(server.url("/api/v1/users/me"))
        .header("authorization", format!("Bearer {}", alice.token))
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::UNAUTHORIZED);

    // The active WebSocket must be closed promptly without waiting for the 30s heartbeat.
    let closed_promptly = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                None
                | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
                | Some(Err(_)) => break true,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        closed_promptly,
        "lazy expiry in authenticate_session must immediately disconnect active WS"
    );

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn change_password_gates_on_live_session_and_expected_password_hash() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let initial_hash = server
        .store
        .get_user_credentials_by_username("alice")
        .await
        .unwrap()
        .unwrap()
        .password_hash
        .unwrap();
    let alice_token_hash = crypto::hash_session_token(&alice.token);

    // 1. Revoke caller's session BEFORE `change_password_and_rotate_sessions` runs (simulating
    //    a concurrent logout or admin revocation racing right after Argon2id verification).
    server
        .store
        .delete_session(alice.user.id, &alice_token_hash)
        .await
        .unwrap();

    let now = utc_now_micros();
    let idle_cutoff = Some(now - time::Duration::days(7));
    let attacker_hash = crypto::hash_password("AttackerOverridePassword123!").unwrap();
    let resurrected_session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: alice.user.id,
        user_agent: Some("ResurrectedClient/1.0".into()),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };

    let result_revoked = server
        .store
        .change_password_and_rotate_sessions(messenger_server::storage::PasswordRotation {
            user_id: alice.user.id,
            current_token_hash: &alice_token_hash,
            expected_password_hash: &initial_hash,
            new_password_hash: attacker_hash.clone(),
            new_session: Some(&resurrected_session),
            now,
            idle_cutoff,
        })
        .await
        .unwrap();
    assert!(
        result_revoked.is_none(),
        "change_password_and_rotate_sessions must return None when caller session was revoked"
    );

    // Password hash was NOT overwritten and session was NOT resurrected in either PG or db-engine.
    let pg_creds = server
        .store
        .postgres()
        .get_user_credentials_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let custom_creds = server
        .store
        .custom_db()
        .get_user_credentials_by_username("alice".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pg_creds.password_hash.as_deref(), Some(initial_hash.as_str()));
    assert_eq!(custom_creds.password_hash, pg_creds.password_hash);
    assert!(
        server
            .store
            .postgres()
            .get_session(&resurrected_session.token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        server
            .store
            .custom_db()
            .get_session(resurrected_session.token.clone())
            .await
            .unwrap()
            .is_none()
    );

    // HTTP endpoint rejects the revoked session with 401.
    let http_revoked = server
        .client
        .post(server.url("/api/v1/auth/change-password"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "current_password": TEST_PASSWORD,
            "new_password": "ShouldNeverApply999!",
            "keep_current_session": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_revoked.status(), StatusCode::UNAUTHORIZED);

    // 2. Active session, but password changed concurrently -> stale `expected_password_hash` returns None.
    let alice_s2 = server.login("alice").await;
    let s2_token_hash = crypto::hash_session_token(&alice_s2.token);
    let concurrent_hash = crypto::hash_password("ConcurrentWinnerPassword456!").unwrap();
    assert!(
        server
            .store
            .update_user_password(alice.user.id, concurrent_hash.clone())
            .await
            .unwrap()
    );

    let now2 = utc_now_micros();
    let stale_pw_session = Session {
        id: Uuid::new_v4(),
        token: crypto::hash_session_token(&crypto::generate_session_token()),
        user_id: alice.user.id,
        user_agent: Some("StalePwClient/1.0".into()),
        created_at: now2,
        last_seen_at: now2,
        expires_at: Some(now2 + time::Duration::days(30)),
    };
    let result_stale_pw = server
        .store
        .change_password_and_rotate_sessions(messenger_server::storage::PasswordRotation {
            user_id: alice.user.id,
            current_token_hash: &s2_token_hash,
            expected_password_hash: &initial_hash,
            new_password_hash: attacker_hash.clone(),
            new_session: Some(&stale_pw_session),
            now: now2,
            idle_cutoff: Some(now2 - time::Duration::days(7)),
        })
        .await
        .unwrap();
    assert!(
        result_stale_pw.is_none(),
        "stale expected_password_hash must return None without overwriting concurrent password change"
    );

    let pg_creds_after = server
        .store
        .postgres()
        .get_user_credentials_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let custom_creds_after = server
        .store
        .custom_db()
        .get_user_credentials_by_username("alice".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pg_creds_after.password_hash.as_deref(),
        Some(concurrent_hash.as_str())
    );
    assert_eq!(custom_creds_after.password_hash, pg_creds_after.password_hash);
    assert!(
        server
            .store
            .get_session(&stale_pw_session.token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        server
            .store
            .get_session(&s2_token_hash)
            .await
            .unwrap()
            .is_some(),
        "precondition failure must roll back and leave existing sessions untouched"
    );

    // 3. Caller session idle-expired relative to `idle_cutoff` -> returns None and rolls back.
    let idle_expired_res = server
        .store
        .change_password_and_rotate_sessions(messenger_server::storage::PasswordRotation {
            user_id: alice.user.id,
            current_token_hash: &s2_token_hash,
            expected_password_hash: &concurrent_hash,
            new_password_hash: attacker_hash,
            new_session: Some(&stale_pw_session),
            now: now2,
            idle_cutoff: Some(now2 + time::Duration::seconds(1)),
        })
        .await
        .unwrap();
    assert!(
        idle_expired_res.is_none(),
        "idle-expired caller session must return None"
    );

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn cookie_csrf_and_allowed_origins_strip_default_ports_80_and_443() {
    use axum::http::{HeaderMap, HeaderValue, Method};
    use messenger_server::routes::{SESSION_COOKIE_NAME, build_router_with_cors, verify_cookie_csrf};

    // 1. Direct CSRF unit checks for default ports (:443 for https, :80 for http) and ALLOWED_ORIGINS.
    let mut https_headers = HeaderMap::new();
    https_headers.insert("host", HeaderValue::from_static("chat.domain.com:443"));
    https_headers.insert("origin", HeaderValue::from_static("https://chat.domain.com"));
    assert!(
        verify_cookie_csrf(&Method::POST, &https_headers, true, None).is_ok(),
        "Host: chat.domain.com:443 must match Origin: https://chat.domain.com"
    );

    let mut http_headers = HeaderMap::new();
    http_headers.insert("host", HeaderValue::from_static("app.example:80"));
    http_headers.insert("origin", HeaderValue::from_static("http://app.example"));
    assert!(
        verify_cookie_csrf(&Method::POST, &http_headers, false, None).is_ok(),
        "Host: app.example:80 must match Origin: http://app.example"
    );

    // Non-default port mismatch must still be rejected.
    let mut non_default_port_headers = HeaderMap::new();
    non_default_port_headers.insert("host", HeaderValue::from_static("chat.domain.com:8443"));
    non_default_port_headers.insert("origin", HeaderValue::from_static("https://chat.domain.com"));
    assert!(verify_cookie_csrf(&Method::POST, &non_default_port_headers, true, None).is_err());

    let mut wrong_scheme_port_headers = HeaderMap::new();
    wrong_scheme_port_headers.insert("host", HeaderValue::from_static("app.example:443"));
    wrong_scheme_port_headers.insert("origin", HeaderValue::from_static("http://app.example"));
    assert!(verify_cookie_csrf(&Method::POST, &wrong_scheme_port_headers, false, None).is_err());

    // 2. End-to-end HTTP checks with ALLOWED_ORIGINS=https://chat.domain.com:443 and same-origin Host:443 / Host:80.
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let cookie_hdr = format!("{SESSION_COOKIE_NAME}={}", alice.token);

    // 2a. Server behind TLS-terminating proxy (`secure_cookies = true`) receiving `Host: chat.domain.com:443`.
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let https_state = AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
        .with_secure_cookies(true);
    let https_app = build_router(https_state);
    let https_task = tokio::spawn(async move {
        let _ = axum::serve(
            https_listener,
            https_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let resp_443 = server
        .client
        .post(format!("http://{https_addr}/api/v1/auth/ws-ticket"))
        .header("host", "chat.domain.com:443")
        .header("cookie", &cookie_hdr)
        .header("origin", "https://chat.domain.com")
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_443.status(), StatusCode::OK);
    https_task.abort();

    // 2b. Plain HTTP server (`secure_cookies = false`) receiving `Host: app.example:80`.
    let resp_80 = server
        .client
        .post(server.url("/api/v1/auth/ws-ticket"))
        .header("host", "app.example:80")
        .header("cookie", &cookie_hdr)
        .header("origin", "http://app.example")
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_80.status(), StatusCode::OK);

    // 2c. Explicit `ALLOWED_ORIGINS=https://chat.domain.com:443` accepts `Origin: https://chat.domain.com`
    //     for both CSRF and CORS headers.
    let allowed = messenger_server::config::parse_allowed_origins("https://chat.domain.com:443")
        .unwrap()
        .unwrap();
    assert_eq!(allowed, vec!["https://chat.domain.com".to_string()]);
    let cors_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cors_addr = cors_listener.local_addr().unwrap();
    let cors_state = AppState::with_admin_token(server.store.clone(), Some(ADMIN_TOKEN.into()))
        .with_allowed_origins(Some(allowed.clone()));
    let cors_app = build_router_with_cors(cors_state, Some(&allowed));
    let cors_task = tokio::spawn(async move {
        let _ = axum::serve(
            cors_listener,
            cors_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let cors_resp = server
        .client
        .post(format!("http://{cors_addr}/api/v1/auth/ws-ticket"))
        .header("cookie", &cookie_hdr)
        .header("origin", "https://chat.domain.com")
        .send()
        .await
        .unwrap();
    assert_eq!(cors_resp.status(), StatusCode::OK);
    assert_eq!(
        cors_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://chat.domain.com")
    );
    cors_task.abort();
}

#[tokio::test]
async fn websocket_activity_touches_session_on_send_and_mark_read_but_not_ping() {
    use messenger_server::crypto;
    use messenger_server::models::{Session, utc_now_micros};

    let idle_ttl = time::Duration::milliseconds(2000);
    let server = TestServer::start_with_state(Some(ADMIN_TOKEN), move |s| {
        s.with_session_idle_ttl(idle_ttl)
            .with_session_touch_interval(time::Duration::milliseconds(200))
    })
    .await;

    // Register users first so Argon2id CPU time does not consume any of the short idle_ttl window.
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;

    let now = utc_now_micros();
    let mint_fresh_session = |user_id: Uuid, ua: &str| {
        let raw = crypto::generate_session_token();
        let hash = crypto::hash_session_token(&raw);
        let session = Session {
            id: Uuid::new_v4(),
            token: hash.clone(),
            user_id,
            user_agent: Some(ua.into()),
            created_at: now,
            last_seen_at: now,
            expires_at: Some(now + time::Duration::days(30)),
        };
        (raw, hash, session)
    };
    let (active_tok, active_hash, active_sess) = mint_fresh_session(alice.user.id, "WsActive/1.0");
    let (passive_tok, passive_hash, passive_sess) =
        mint_fresh_session(alice.user.id, "WsPassive/1.0");
    let (bob_tok, _bob_hash, bob_sess) = mint_fresh_session(bob.user.id, "WsBob/1.0");
    server.store.create_session(&active_sess).await.unwrap();
    server.store.create_session(&passive_sess).await.unwrap();
    server.store.create_session(&bob_sess).await.unwrap();

    let mut ws_active = server.connect_ws(&active_tok).await;
    let mut ws_passive = server.connect_ws(&passive_tok).await;
    let mut ws_bob = server.connect_ws(&bob_tok).await;

    let initial_active_seen = server
        .store
        .postgres()
        .get_session(&active_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    let initial_passive_seen = server
        .store
        .postgres()
        .get_session(&passive_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    let original_deadlines_max = initial_active_seen.max(initial_passive_seen) + idle_ttl;

    // 1. Sleep past `session_touch_interval` (200ms) with generous margin so SendMessage
    //    pushes the idle deadline well past the original deadline, then send passive `Ping`.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_ws_alive(&mut ws_active).await;
    assert_ws_alive(&mut ws_passive).await;

    let after_ping_active_pg = server
        .store
        .postgres()
        .get_session(&active_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    let after_ping_passive_pg = server
        .store
        .postgres()
        .get_session(&passive_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    assert_eq!(
        after_ping_active_pg, initial_active_seen,
        "passive Ping must NOT advance last_seen_at"
    );
    assert_eq!(
        after_ping_passive_pg, initial_passive_seen,
        "passive Ping must NOT advance last_seen_at"
    );

    // 2. Send a user-initiated `SendMessage` on `ws_active` past `session_touch_interval`.
    //    This MUST advance `last_seen_at` in BOTH PG and db-engine and extend the idle deadline.
    ws_send(
        &mut ws_active,
        json!({
            "type": "send_message",
            "client_msg_id": "ws-touch-1",
            "recipient_id": bob.user.id,
            "body": "hello from active ws",
        }),
    )
    .await;
    let conv_id = loop {
        match next_ws_frame(&mut ws_active).await {
            ServerWsMessage::MessageAck { message, .. } => break message.conversation_id,
            ServerWsMessage::Delivered { .. } => continue,
            other => panic!("expected MessageAck, got {other:?}"),
        }
    };
    // Bob receives Alice's message and replies so Alice has an unread message to mark read later.
    match next_ws_frame(&mut ws_bob).await {
        ServerWsMessage::Message { .. } => {}
        other => panic!("expected Message for bob, got {other:?}"),
    }
    ws_send(
        &mut ws_bob,
        json!({
            "type": "send_message",
            "client_msg_id": "bob-reply-1",
            "conversation_id": conv_id,
            "body": "reply from bob",
        }),
    )
    .await;
    let bob_msg_seq = loop {
        match next_ws_frame(&mut ws_bob).await {
            ServerWsMessage::MessageAck { message, .. } => break message.seq,
            ServerWsMessage::Delivered { .. } => continue,
            other => panic!("expected MessageAck for bob, got {other:?}"),
        }
    };
    // Drain Bob's message (and any delivery frame) on `ws_active`.
    loop {
        match next_ws_frame(&mut ws_active).await {
            ServerWsMessage::Message { message } if message.seq == bob_msg_seq => break,
            ServerWsMessage::Delivered { .. } => continue,
            other => panic!("unexpected frame on ws_active while waiting for bob reply: {other:?}"),
        }
    }

    let after_send_pg = server
        .store
        .postgres()
        .get_session(&active_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    let after_send_custom = server
        .store
        .custom_db()
        .get_session(active_hash.clone())
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    assert!(
        after_send_pg > initial_active_seen,
        "SendMessage past touch interval must advance last_seen_at"
    );
    assert_eq!(
        after_send_pg, after_send_custom,
        "last_seen_at must match between PG and db-engine after WS SendMessage"
    );

    // 3. Sleep just past the ORIGINAL idle deadline (still well before `after_send_pg + idle_ttl`).
    let now = utc_now_micros();
    let target = original_deadlines_max + time::Duration::milliseconds(80);
    if target > now {
        let wait_ms = (target - now).whole_milliseconds().max(1) as u64;
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }

    // `ws_passive` (which only sent Ping) is past its original idle deadline and closes on next frame.
    ws_send(&mut ws_passive, json!({ "type": "ping" })).await;
    expect_ws_closed(&mut ws_passive).await;

    // `ws_active` stays alive past the original idle deadline and sending `MarkRead` advances `last_seen_at` again!
    ws_send(
        &mut ws_active,
        json!({
            "type": "mark_read",
            "conversation_id": conv_id,
            "seq": bob_msg_seq,
        }),
    )
    .await;
    // Wait for `ws_active` to receive its ReadUpdated frame (confirming MarkRead + touch completed).
    loop {
        match next_ws_frame(&mut ws_active).await {
            ServerWsMessage::ReadUpdated {
                conversation_id,
                last_read_seq,
                ..
            } if conversation_id == conv_id && last_read_seq == bob_msg_seq => break,
            ServerWsMessage::Delivered { .. } => continue,
            other => {
                panic!("unexpected frame on ws_active while waiting for ReadUpdated: {other:?}")
            }
        }
    }
    assert_ws_alive(&mut ws_active).await;

    let after_mark_read_pg = server
        .store
        .postgres()
        .get_session(&active_hash)
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    let after_mark_read_custom = server
        .store
        .custom_db()
        .get_session(active_hash.clone())
        .await
        .unwrap()
        .unwrap()
        .last_seen_at;
    assert!(
        after_mark_read_pg > after_send_pg,
        "MarkRead past touch interval must advance last_seen_at again"
    );
    assert_eq!(
        after_mark_read_pg, after_mark_read_custom,
        "last_seen_at must match between PG and db-engine after WS MarkRead"
    );

    let stats = server.stats().await;
    assert_eq!(stats.write_errors, 0);
    assert_eq!(stats.read_mismatches, 0);
    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);

    let _ = ws_active.close(None).await;
    let _ = ws_bob.close(None).await;
}
