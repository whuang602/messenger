use super::*;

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
async fn concurrent_mark_message_delivered_returns_authoritative_timestamp_for_loser() {
    let server = TestServer::start().await;
    let alice = server.register("race_alice").await;
    let bob = server.register("race_bob").await;

    let msg = server
        .send_message(
            &alice.token,
            json!({ "recipient_id": bob.user.id, "body": "concurrent delivery race" }),
        )
        .await;

    let base = messenger_server::models::utc_now_micros();
    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..16i64 {
        let store = server.store.clone();
        let msg_id = msg.id;
        let ts = base + time::Duration::microseconds(i * 1000);
        join_set.spawn(async move { store.mark_message_delivered(msg_id, ts).await });
    }

    let mut outcomes = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        let update = joined
            .expect("task join")
            .expect("mark_message_delivered ok")
            .expect("message must exist");
        outcomes.push(update);
    }

    assert_eq!(outcomes.len(), 16);
    let winners = outcomes.iter().filter(|u| u.newly_delivered).count();
    assert_eq!(winners, 1, "exactly one concurrent caller must win delivery");
    let authoritative_ts = outcomes
        .iter()
        .find(|u| u.newly_delivered)
        .unwrap()
        .delivered_at;
    for u in &outcomes {
        assert_eq!(
            u.delivered_at, authoritative_ts,
            "every loser must observe the winner's authoritative delivered_at"
        );
        assert_eq!(u.conversation_id, msg.conversation_id);
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn non_member_forbidden_send_consumes_rate_limit_slot() {
    let server =
        TestServer::start_with_state(Some(ADMIN_TOKEN), |s| s.with_max_messages_per_minute(3))
            .await;
    let alice = server.register("rl_alice").await;
    let _bob = server.register("rl_bob").await;
    let carol = server.register("rl_carol").await;
    let conv = server.direct_conversation(&alice.token, "rl_bob").await;

    // Pre-DB 400 validation errors remain refunded and do not lock Carol out prematurely.
    for _ in 0..4 {
        let bad = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&carol.token)
            .json(&json!({ "conversation_id": conv.id, "body": "   " }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }

    // Non-member 403 attempts must consume slots (no refund), hitting 429 on attempt #4.
    for attempt in 1..=3 {
        let forbidden = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&carol.token)
            .json(&json!({ "conversation_id": conv.id, "body": "probe" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            forbidden.status(),
            StatusCode::FORBIDDEN,
            "attempt {attempt} should return 403"
        );
    }

    let throttled = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&carol.token)
        .json(&json!({ "conversation_id": conv.id, "body": "probe" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        throttled.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "non-member 403 flood must hit 429 once slots are consumed"
    );
}

