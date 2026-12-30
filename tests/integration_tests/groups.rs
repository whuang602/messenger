use super::*;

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

// ---------------------------------------------------------------------------
// Phase 2: Session inventory, revocation, logout-all, idle expiry,
// password rotation, admin revocation, HttpOnly cookie auth, CSRF & CORS
// ---------------------------------------------------------------------------

