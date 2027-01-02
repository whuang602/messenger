use tempfile::tempdir;
use uuid::Uuid;

use messenger_server::hub::{ConnectionHub, HUB_CHANNEL_CAPACITY};
use messenger_server::models::{
    Conversation, ConversationKind, Message, ServerWsMessage, Session, User,
    direct_conversation_key, normalize_username, utc_now_micros,
};
use messenger_server::storage::StorageError;
use messenger_server::storage::custom_db::CustomDbStore;

#[tokio::test]
async fn custom_db_roundtrip_and_persistence() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("custom.db");

    let alice = User {
        id: Uuid::new_v4(),
        username: "alice".into(),
        created_at: utc_now_micros(),
    };
    let bob = User {
        id: Uuid::new_v4(),
        username: "bob".into(),
        created_at: utc_now_micros(),
    };

    let session_now = utc_now_micros();
    let session = Session {
        id: Uuid::new_v4(),
        token: Uuid::new_v4().to_string(),
        user_id: alice.id,
        user_agent: Some("test-agent/1.0".into()),
        created_at: session_now,
        last_seen_at: session_now,
        expires_at: None,
    };

    let mut members = vec![alice.id, bob.id];
    members.sort();
    let conv = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Direct,
        direct_key: Some(direct_conversation_key(alice.id, bob.id)),
        name: None,
        creator_id: None,
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members,
        last_seq: 0,
        created_at: utc_now_micros(),
    };

    let msg1 = Message {
        id: Uuid::new_v4(),
        conversation_id: conv.id,
        seq: 1,
        sender_id: alice.id,
        recipient_id: Some(bob.id),
        content_type: "text/plain".into(),
        body: "Hello Bob!".into(),
        attachment: None,
        created_at: utc_now_micros(),
        delivered_at: None,
    };
    let msg2 = Message {
        id: Uuid::new_v4(),
        conversation_id: conv.id,
        seq: 2,
        sender_id: alice.id,
        recipient_id: Some(bob.id),
        content_type: "text/plain".into(),
        body: "Second message".into(),
        attachment: None,
        created_at: utc_now_micros(),
        delivered_at: None,
    };

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        store.put_user(alice.clone()).await.unwrap();
        store.put_user(bob.clone()).await.unwrap();
        store.put_session(session.clone()).await.unwrap();
        store.put_conversation(conv.clone()).await.unwrap();
        store.put_message(msg1.clone()).await.unwrap();
        store.put_message(msg2.clone()).await.unwrap();

        assert_eq!(
            store.get_user_by_id(alice.id).await.unwrap(),
            Some(alice.clone())
        );
        assert_eq!(
            store.get_user_by_username("bob".into()).await.unwrap(),
            Some(bob.clone())
        );
        assert_eq!(store.list_users().await.unwrap().len(), 2);

        assert_eq!(
            store.get_session(session.token.clone()).await.unwrap(),
            Some(session.clone())
        );

        let undelivered = store.list_undelivered_messages(bob.id).await.unwrap();
        assert_eq!(undelivered, vec![msg1.clone(), msg2.clone()]);

        // Mark msg1 delivered and verify undelivered queue updates.
        let delivered_at = utc_now_micros();
        let updated = store
            .mark_message_delivered(msg1.id, delivered_at)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.delivered_at, Some(delivered_at));
        assert_eq!(
            store.list_undelivered_messages(bob.id).await.unwrap(),
            vec![msg2.clone()]
        );

        // Delete session (exercises db-engine delete tombstones).
        store.delete_session(session.token.clone()).await.unwrap();
        assert_eq!(
            store.get_session(session.token.clone()).await.unwrap(),
            None
        );
        assert!(store.list_sessions().await.unwrap().is_empty());
    }

    // Re-open the exact same db-engine file from disk and verify everything persisted.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    assert_eq!(
        reopened.get_user_by_id(alice.id).await.unwrap(),
        Some(alice)
    );
    assert_eq!(reopened.get_session(session.token).await.unwrap(), None);

    let history = reopened.list_messages(conv.id, 0, 10).await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].seq, 1);
    assert!(history[0].delivered_at.is_some());
    assert_eq!(history[1].seq, 2);
    assert!(history[1].delivered_at.is_none());

    let paged = reopened.list_messages(conv.id, 1, 10).await.unwrap();
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].id, msg2.id);
}

#[test]
fn username_and_direct_key_helpers() {
    use messenger_server::models::has_visible_message_content;

    assert_eq!(normalize_username("Alice_01").unwrap(), "alice_01");
    assert!(normalize_username("  Alice_01 ").is_err());
    assert!(normalize_username(" alice").is_err());
    assert!(normalize_username("alice ").is_err());
    assert!(normalize_username("a").is_err());
    assert!(normalize_username("bad name!").is_err());

    assert!(!has_visible_message_content(""));
    assert!(!has_visible_message_content("   \t\n "));
    assert!(!has_visible_message_content("\u{200b}"));
    assert!(!has_visible_message_content("\u{200b}\u{200c}\u{200d}"));
    assert!(!has_visible_message_content("\u{feff}"));
    assert!(!has_visible_message_content("\u{3164}"));
    assert!(!has_visible_message_content("\u{2800}"));
    assert!(has_visible_message_content("a\u{200b}b"));
    assert!(has_visible_message_content("👨‍👩‍👧‍👦"));

    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    assert_eq!(direct_conversation_key(a, b), direct_conversation_key(b, a));
}

#[test]
fn connection_hub_tracks_multiple_sessions_and_cleans_stale() {
    let hub = ConnectionHub::new();
    let user_id = Uuid::new_v4();

    let (c1, mut rx1) = hub.register(user_id);
    let (c2, rx2) = hub.register(user_id);
    assert!(hub.is_online(user_id));
    assert_eq!(hub.online_user_count(), 1);

    // Drop rx2 to simulate a disconnected socket; hub should deliver to c1 and prune c2.
    drop(rx2);
    let sent = hub.send_to_user(user_id, ServerWsMessage::Pong);
    assert_eq!(sent, 1);
    assert!(matches!(rx1.try_recv(), Ok(ServerWsMessage::Pong)));

    hub.unregister(user_id, c1);
    hub.unregister(user_id, c2);
    assert!(!hub.is_online(user_id));
    assert_eq!(hub.online_user_count(), 0);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_user(name: &str) -> User {
    User {
        id: Uuid::new_v4(),
        username: name.into(),
        created_at: utc_now_micros(),
    }
}

fn make_conversation(a: Uuid, b: Uuid) -> Conversation {
    let mut members = vec![a, b];
    members.sort();
    Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Direct,
        direct_key: Some(direct_conversation_key(a, b)),
        name: None,
        creator_id: None,
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members,
        last_seq: 0,
        created_at: utc_now_micros(),
    }
}

fn make_message(conv: &Conversation, sender: Uuid, recipient: Uuid, seq: i64) -> Message {
    Message {
        id: Uuid::new_v4(),
        conversation_id: conv.id,
        seq,
        sender_id: sender,
        recipient_id: Some(recipient),
        content_type: "text/plain".into(),
        body: format!("message #{seq}"),
        attachment: None,
        created_at: utc_now_micros(),
        delivered_at: None,
    }
}

// ---------------------------------------------------------------------------
// File lock & permissions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn second_open_on_same_path_fails_fast_until_shutdown() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("locked.db");

    let first = CustomDbStore::open(&db_path).expect("first open");

    let started = std::time::Instant::now();
    let second = CustomDbStore::open(&db_path);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "lock contention must fail fast, not block"
    );
    let err = second.expect_err("second open must fail while locked");
    assert!(
        err.to_string().contains("locked"),
        "unexpected lock error: {err}"
    );

    // Data written by the first handle is unaffected by the failed open.
    let alice = make_user("alice");
    first.put_user(alice.clone()).await.unwrap();

    first.shutdown().await;
    // Shutdown is idempotent.
    first.shutdown().await;

    // Operations after shutdown fail cleanly rather than hanging or panicking.
    assert!(first.get_user_by_id(alice.id).await.is_err());

    let reopened = CustomDbStore::open(&db_path).expect("open after shutdown releases lock");
    assert_eq!(
        reopened.get_user_by_id(alice.id).await.unwrap(),
        Some(alice)
    );
}

#[tokio::test]
async fn lock_is_released_when_last_handle_is_dropped() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("dropped.db");

    {
        let store = CustomDbStore::open(&db_path).expect("first open");
        let clone = store.clone();
        store.put_user(make_user("alice")).await.unwrap();
        drop(store);
        // A remaining clone keeps the lock held.
        assert!(CustomDbStore::open(&db_path).is_err());
        drop(clone);
    }

    let reopened = CustomDbStore::open(&db_path).expect("open after drop releases lock");
    assert_eq!(reopened.list_users().await.unwrap().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn custom_db_file_is_created_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("perms.db");
    let store = CustomDbStore::open(&db_path).expect("open");
    store.put_user(make_user("alice")).await.unwrap();

    let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "custom db file must be 0600, got {mode:o}");
    store.shutdown().await;
}

// ---------------------------------------------------------------------------
// Write semantics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn put_conversation_never_regresses_last_seq() {
    let dir = tempdir().expect("tempdir");
    let store = CustomDbStore::open(dir.path().join("seq.db")).expect("open");

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();

    let conv = make_conversation(alice.id, bob.id);
    store.put_conversation(conv.clone()).await.unwrap();

    for seq in 1..=3 {
        store
            .put_message(make_message(&conv, alice.id, bob.id, seq))
            .await
            .unwrap();
    }
    assert_eq!(
        store
            .get_conversation(conv.id)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        3
    );

    // A stale snapshot (last_seq = 0) must not roll the counter back.
    store.put_conversation(conv.clone()).await.unwrap();
    assert_eq!(
        store
            .get_conversation(conv.id)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        3
    );

    // A stale-but-nonzero snapshot is also ignored for last_seq...
    let mut stale = conv.clone();
    stale.last_seq = 1;
    store.put_conversation(stale).await.unwrap();
    assert_eq!(
        store
            .get_conversation(conv.id)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        3
    );

    // ...while a newer one advances it.
    let mut newer = conv.clone();
    newer.last_seq = 7;
    store.put_conversation(newer).await.unwrap();
    assert_eq!(
        store
            .get_conversation(conv.id)
            .await
            .unwrap()
            .unwrap()
            .last_seq,
        7
    );

    // Existing history is still intact and readable.
    assert_eq!(store.list_messages(conv.id, 0, 10).await.unwrap().len(), 3);
}

#[tokio::test]
async fn mark_delivered_reports_not_found_and_put_message_preserves_delivered_at() {
    let dir = tempdir().expect("tempdir");
    let store = CustomDbStore::open(dir.path().join("delivered.db")).expect("open");

    // Missing message -> NotFound (so mirrored callers record drift).
    let missing = store
        .mark_message_delivered(Uuid::new_v4(), utc_now_micros())
        .await;
    assert!(
        matches!(missing, Err(StorageError::NotFound(_))),
        "expected NotFound, got {missing:?}"
    );

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();
    let conv = make_conversation(alice.id, bob.id);
    store.put_conversation(conv.clone()).await.unwrap();

    let msg = make_message(&conv, alice.id, bob.id, 1);
    store.put_message(msg.clone()).await.unwrap();

    let first_ts = utc_now_micros();
    let updated = store
        .mark_message_delivered(msg.id, first_ts)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.delivered_at, Some(first_ts));
    assert!(
        store
            .list_undelivered_messages(bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Re-putting the original (undelivered) snapshot must not erase delivered_at
    // nor resurrect the message in the undelivered queue.
    store.put_message(msg.clone()).await.unwrap();
    let stored = store.get_message(msg.id).await.unwrap().unwrap();
    assert_eq!(stored.delivered_at, Some(first_ts));
    assert!(
        store
            .list_undelivered_messages(bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // A repeated mark keeps the first timestamp (idempotent).
    let later = first_ts + time::Duration::seconds(60);
    let again = store
        .mark_message_delivered(msg.id, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.delivered_at, Some(first_ts));
}

#[tokio::test]
async fn list_messages_before_paginates_newest_page_in_ascending_order() {
    let dir = tempdir().expect("tempdir");
    let store = CustomDbStore::open(dir.path().join("before.db")).expect("open");

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();
    let conv = make_conversation(alice.id, bob.id);
    store.put_conversation(conv.clone()).await.unwrap();
    for seq in 1..=5 {
        store
            .put_message(make_message(&conv, alice.id, bob.id, seq))
            .await
            .unwrap();
    }

    let seqs = |msgs: &[Message]| msgs.iter().map(|m| m.seq).collect::<Vec<_>>();

    // Newest `limit` messages strictly below the cursor, ordered seq ASC.
    let page1 = store.list_messages_before(conv.id, 6, 2).await.unwrap();
    assert_eq!(seqs(&page1), vec![4, 5]);

    let page2 = store.list_messages_before(conv.id, 4, 2).await.unwrap();
    assert_eq!(seqs(&page2), vec![2, 3]);

    let page3 = store.list_messages_before(conv.id, 2, 2).await.unwrap();
    assert_eq!(seqs(&page3), vec![1]);

    assert!(
        store
            .list_messages_before(conv.id, 1, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        seqs(&store.list_messages_before(conv.id, 100, 10).await.unwrap()),
        vec![1, 2, 3, 4, 5]
    );
}

// ---------------------------------------------------------------------------
// ConnectionHub
// ---------------------------------------------------------------------------

#[test]
fn send_to_conn_targets_only_the_requested_connection() {
    let hub = ConnectionHub::new();
    let user_id = Uuid::new_v4();

    let (tab_a, mut rx_a) = hub.register(user_id);
    let (tab_b, mut rx_b) = hub.register(user_id);

    assert!(hub.send_to_conn(user_id, tab_a, ServerWsMessage::Pong));
    assert!(matches!(rx_a.try_recv(), Ok(ServerWsMessage::Pong)));
    assert!(
        rx_b.try_recv().is_err(),
        "tab B must not receive tab A's frame"
    );

    // Unknown connection / unknown user -> false, nothing delivered.
    assert!(!hub.send_to_conn(user_id, tab_b + 1000, ServerWsMessage::Pong));
    assert!(!hub.send_to_conn(Uuid::new_v4(), tab_a, ServerWsMessage::Pong));

    // Broadcast still reaches both tabs.
    assert_eq!(hub.send_to_user(user_id, ServerWsMessage::Pong), 2);
    assert!(rx_a.try_recv().is_ok());
    assert!(rx_b.try_recv().is_ok());
}

#[test]
fn disconnect_session_only_signals_matching_session_connections() {
    let hub = ConnectionHub::new();
    let user_id = Uuid::new_v4();

    let (conn_1, _rx_1, shutdown_1) = hub.register_with_session(user_id, "token-one");
    let (_conn_2, _rx_2, shutdown_2) = hub.register_with_session(user_id, "token-one");
    let (conn_3, _rx_3, shutdown_3) = hub.register_with_session(user_id, "token-two");

    assert_eq!(hub.disconnect_session(user_id, "token-one"), 2);
    assert!(*shutdown_1.borrow());
    assert!(*shutdown_2.borrow());
    assert!(!*shutdown_3.borrow());

    // Revoked connections are no longer routable; the other session survives.
    assert!(!hub.send_to_conn(user_id, conn_1, ServerWsMessage::Pong));
    assert!(hub.send_to_conn(user_id, conn_3, ServerWsMessage::Pong));
    assert!(hub.is_online(user_id));

    // Empty tokens never match anything, and repeats are no-ops.
    assert_eq!(hub.disconnect_session(user_id, ""), 0);
    assert_eq!(hub.disconnect_session(user_id, "token-one"), 0);

    assert_eq!(hub.disconnect_session(user_id, "token-two"), 1);
    assert!(!hub.is_online(user_id));
    assert_eq!(hub.online_user_count(), 0);
}

#[test]
fn full_outbound_queue_evicts_slow_consumer_without_affecting_others() {
    let hub = ConnectionHub::new();
    let user_id = Uuid::new_v4();

    let (slow, mut slow_rx, slow_shutdown) = hub.register_with_session(user_id, "slow");
    let (fast, mut fast_rx, fast_shutdown) = hub.register_with_session(user_id, "fast");

    // Fill the slow consumer's bounded queue via targeted sends (never drained).
    for _ in 0..HUB_CHANNEL_CAPACITY {
        assert!(hub.send_to_conn(user_id, slow, ServerWsMessage::Pong));
    }
    assert!(!*slow_shutdown.borrow());

    // One more frame overflows the queue -> the connection is evicted + signalled.
    assert!(!hub.send_to_conn(user_id, slow, ServerWsMessage::Pong));
    assert!(
        *slow_shutdown.borrow(),
        "evicted consumer must be signalled to close"
    );
    assert!(!hub.send_to_conn(user_id, slow, ServerWsMessage::Pong));

    // The healthy tab is untouched and remains online.
    assert!(!*fast_shutdown.borrow());
    assert!(hub.is_online(user_id));
    assert!(hub.send_to_conn(user_id, fast, ServerWsMessage::Pong));
    assert!(fast_rx.try_recv().is_ok());

    // Already-queued frames remain readable so the writer can flush them.
    let mut drained = 0;
    while slow_rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, HUB_CHANNEL_CAPACITY);
}

#[test]
fn full_outbound_queue_evicts_slow_consumer_on_broadcast() {
    let hub = ConnectionHub::new();
    let user_id = Uuid::new_v4();

    let (_slow, _slow_rx, slow_shutdown) = hub.register_with_session(user_id, "slow");
    let (_fast, mut fast_rx, _fast_shutdown) = hub.register_with_session(user_id, "fast");

    let mut last_delivered = 0;
    for _ in 0..=HUB_CHANNEL_CAPACITY {
        last_delivered = hub.send_to_user(user_id, ServerWsMessage::Pong);
        // Keep the fast consumer drained.
        while fast_rx.try_recv().is_ok() {}
    }

    assert_eq!(
        last_delivered, 1,
        "only the healthy connection accepts the overflow frame"
    );
    assert!(*slow_shutdown.borrow());
    assert!(hub.is_online(user_id));
}

#[tokio::test]
async fn custom_db_image_attachment_byte_for_byte_persistence() {
    use messenger_server::models::{Attachment, AttachmentMeta, sha256_hex};

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("attachments_test.db");

    // Build a PNG-headed binary payload containing every byte value 0x00..=0xFF
    // plus a 1.5 MiB pseudo-random binary payload to stress raw db-engine storage.
    let mut all_bytes_png = Vec::with_capacity(8 + 256 * 16);
    all_bytes_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for _ in 0..16 {
        for b in 0u8..=255 {
            all_bytes_png.push(b);
        }
    }

    let mut large_jpeg = Vec::with_capacity(1_500_000);
    large_jpeg.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1]);
    let mut x: u32 = 0x1234_5678;
    while large_jpeg.len() < 1_500_000 - 2 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        large_jpeg.push((x >> 24) as u8);
    }
    large_jpeg.extend_from_slice(&[0xFF, 0xD9]);

    let conv_id = Uuid::new_v4();
    let uploader_id = Uuid::new_v4();

    let att_png = Attachment {
        meta: AttachmentMeta {
            id: Uuid::new_v4(),
            conversation_id: conv_id,
            uploader_id,
            content_type: "image/png".into(),
            filename: "all_bytes.png".into(),
            byte_size: all_bytes_png.len() as i64,
            sha256: sha256_hex(&all_bytes_png),
            created_at: utc_now_micros(),
        },
        data: all_bytes_png.clone(),
    };
    let att_jpg = Attachment {
        meta: AttachmentMeta {
            id: Uuid::new_v4(),
            conversation_id: conv_id,
            uploader_id,
            content_type: "image/jpeg".into(),
            filename: "large_photo.jpg".into(),
            byte_size: large_jpeg.len() as i64,
            sha256: sha256_hex(&large_jpeg),
            created_at: utc_now_micros(),
        },
        data: large_jpeg.clone(),
    };

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        store.put_attachment(att_png.clone()).await.unwrap();
        store.put_attachment(att_jpg.clone()).await.unwrap();
        store.shutdown().await;
    }

    // Reopen from disk and verify exact byte-for-byte equality and SHA-256 integrity.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    let got_png = reopened.get_attachment(att_png.meta.id).await.unwrap().expect("png");
    let got_jpg = reopened.get_attachment(att_jpg.meta.id).await.unwrap().expect("jpg");

    assert_eq!(got_png.meta, att_png.meta);
    assert_eq!(got_png.data.len(), all_bytes_png.len());
    assert_eq!(got_png.data, all_bytes_png, "PNG bytes must match byte-for-byte");
    assert_eq!(sha256_hex(&got_png.data), att_png.meta.sha256);

    assert_eq!(got_jpg.meta, att_jpg.meta);
    assert_eq!(got_jpg.data.len(), large_jpeg.len());
    assert_eq!(got_jpg.data, large_jpeg, "1.5 MiB JPEG must match byte-for-byte");
    assert_eq!(sha256_hex(&got_jpg.data), att_jpg.meta.sha256);

    let metas = reopened.list_all_attachment_metas().await.unwrap();
    assert_eq!(metas.len(), 2);
    reopened.shutdown().await;
}

#[test]
fn normalize_group_name_validation_rules() {
    use messenger_server::models::{MAX_GROUP_NAME_CHARS, normalize_group_name};

    assert_eq!(
        normalize_group_name("  Engineering Core  ").unwrap(),
        "Engineering Core"
    );
    assert_eq!(
        normalize_group_name("🚀 Team Alpha").unwrap(),
        "🚀 Team Alpha"
    );

    // Exact boundary: 64 ASCII chars (64 bytes) ok; 65 chars rejected.
    let ok_64 = "a".repeat(MAX_GROUP_NAME_CHARS);
    assert_eq!(normalize_group_name(&ok_64).unwrap(), ok_64);
    assert!(normalize_group_name(&"a".repeat(MAX_GROUP_NAME_CHARS + 1)).is_err());

    // Exact UTF-8 byte boundary: 32 x 4-byte emoji = 128 bytes ok; 33 = 132 bytes rejected.
    let ok_128_bytes = "🚀".repeat(32);
    assert_eq!(ok_128_bytes.len(), 128);
    assert_eq!(normalize_group_name(&ok_128_bytes).unwrap(), ok_128_bytes);
    let too_many_bytes = "🚀".repeat(33);
    assert_eq!(too_many_bytes.len(), 132);
    assert!(normalize_group_name(&too_many_bytes).is_err());

    // Empty / invisible-only names rejected.
    for bad in [
        "",
        "    ",
        "\t  \n ",
        "\u{200b}",
        "\u{200b}\u{feff}\u{200d}",
        "\u{3164}",
        "\u{2800}",
    ] {
        assert!(
            normalize_group_name(bad).is_err(),
            "expected empty/invisible name {bad:?} to be rejected"
        );
    }

    // NUL, C0/C1 controls, DEL, BiDi override/isolate, U+2028/U+2029, and mixed zero-width/invisible spoof chars rejected.
    for bad in [
        "team\0alpha",
        "team\nalpha",
        "team\ralpha",
        "team\x1b[31malpha",
        "team\x7falpha",
        "team\u{0085}alpha",
        "team\u{009b}alpha",
        "team\u{00ad}alpha",
        "team\u{034f}alpha",
        "team\u{061c}alpha",
        "Design\u{200b}",
        "Design\u{200c}Team",
        "team\u{200e}alpha",
        "team\u{200f}alpha",
        "Line1\u{2028}Line2",
        "Para1\u{2029}Para2",
        "team\u{202a}alpha",
        "team\u{202e}alpha",
        "team\u{2060}alpha",
        "team\u{2066}alpha",
        "team\u{2069}alpha",
        "Design\u{feff}",
        "Design\u{2800}Blank",
        "Design\u{3164}Filler",
    ] {
        assert!(
            normalize_group_name(bad).is_err(),
            "expected unsafe/invisible-spoofed name {bad:?} to be rejected"
        );
    }

    // Standard emoji ZWJ (U+200D) and VS16 (U+FE0F) sequences inside visible names remain allowed.
    for ok in [
        "Family 👨\u{200d}👩\u{200d}👧\u{200d}👦",
        "Heart ❤\u{fe0f}\u{200d}🔥",
    ] {
        assert_eq!(
            normalize_group_name(ok).unwrap(),
            ok,
            "expected emoji ZWJ/VS16 name {ok:?} to be accepted"
        );
    }
}

#[tokio::test]
async fn custom_db_group_lifecycle_and_member_cleanup() {
    use messenger_server::models::ReadCursor;

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("group_lifecycle.db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    let charlie = make_user("charlie");
    let dave = make_user("dave");

    let mut initial_members = vec![alice.id, bob.id, charlie.id];
    initial_members.sort();
    let group = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Group,
        direct_key: None,
        name: Some("Launch Squad".into()),
        creator_id: Some(alice.id),
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members: initial_members.clone(),
        last_seq: 0,
        created_at: utc_now_micros(),
    };

    let msg1 = Message {
        id: Uuid::new_v4(),
        conversation_id: group.id,
        seq: 1,
        sender_id: alice.id,
        recipient_id: None,
        content_type: "text/plain".into(),
        body: "Welcome team!".into(),
        attachment: None,
        created_at: utc_now_micros(),
        delivered_at: None,
    };
    let msg2 = Message {
        id: Uuid::new_v4(),
        conversation_id: group.id,
        seq: 2,
        sender_id: bob.id,
        recipient_id: None,
        content_type: "text/plain".into(),
        body: "Ready to ship".into(),
        attachment: None,
        created_at: utc_now_micros(),
        delivered_at: None,
    };

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        for u in [&alice, &bob, &charlie, &dave] {
            store.put_user(u.clone()).await.unwrap();
        }
        store.put_conversation(group.clone()).await.unwrap();
        store.put_message(msg1.clone()).await.unwrap();
        store.put_message(msg2.clone()).await.unwrap();

        // Check unread counts across all 3 members.
        let alice_sum = store.list_user_conversation_summaries(alice.id).await.unwrap();
        assert_eq!(alice_sum.len(), 1);
        assert_eq!(alice_sum[0].unread_count, 1); // msg2 from bob
        assert_eq!(alice_sum[0].name.as_deref(), Some("Launch Squad"));
        assert_eq!(alice_sum[0].creator_id, Some(alice.id));

        let bob_sum = store.list_user_conversation_summaries(bob.id).await.unwrap();
        assert_eq!(bob_sum[0].unread_count, 1); // msg1 from alice

        let charlie_sum = store.list_user_conversation_summaries(charlie.id).await.unwrap();
        assert_eq!(charlie_sum[0].unread_count, 2); // msg1 + msg2

        // Bob advances read cursor to seq 2.
        store
            .put_read_cursor(ReadCursor {
                conversation_id: group.id,
                user_id: bob.id,
                last_read_seq: 2,
            })
            .await
            .unwrap();
        let bob_sum = store.list_user_conversation_summaries(bob.id).await.unwrap();
        assert_eq!(bob_sum[0].unread_count, 0);
        assert_eq!(bob_sum[0].last_read_seq, 2);

        // Add dave to existing group with 2 messages: dave should see unread_count == 2.
        let mut with_dave = store.get_conversation(group.id).await.unwrap().unwrap();
        with_dave.members.push(dave.id);
        with_dave.members.sort();
        store.put_conversation(with_dave.clone()).await.unwrap();
        let dave_sum = store.list_user_conversation_summaries(dave.id).await.unwrap();
        assert_eq!(dave_sum.len(), 1);
        assert_eq!(dave_sum[0].unread_count, 2);

        // Rename group.
        let mut renamed = with_dave.clone();
        renamed.name = Some("Launch Squad v2".into());
        store.put_conversation(renamed.clone()).await.unwrap();
        assert_eq!(
            store
                .get_conversation(group.id)
                .await
                .unwrap()
                .unwrap()
                .name
                .as_deref(),
            Some("Launch Squad v2")
        );

        // Remove bob: must clean user_convs, read_cursor, and conv_unread_seqs.
        let mut without_bob = renamed.clone();
        without_bob.members.retain(|&id| id != bob.id);
        store
            .remove_conversation_member(without_bob.clone(), bob.id, Vec::new())
            .await
            .unwrap();

        assert!(store.list_user_conversations(bob.id).await.unwrap().is_empty());
        assert_eq!(store.get_read_cursor(group.id, bob.id).await.unwrap(), None);
        let all_cursors = store.list_all_read_cursors().await.unwrap();
        assert!(all_cursors.iter().all(|c| c.user_id != bob.id));

        // A late put_read_cursor for removed non-member bob must be a no-op so it
        // cannot stick and corrupt state if bob is later re-added.
        store
            .put_read_cursor(ReadCursor {
                conversation_id: group.id,
                user_id: bob.id,
                last_read_seq: 2,
            })
            .await
            .unwrap();
        assert_eq!(store.get_read_cursor(group.id, bob.id).await.unwrap(), None);

        // Re-adding bob starts bob with fresh cursor 0 and unread_count == 1 (only alice's msg1).
        store.put_conversation(renamed.clone()).await.unwrap();
        let bob_readded = store.list_user_conversation_summaries(bob.id).await.unwrap();
        assert_eq!(bob_readded.len(), 1);
        assert_eq!(bob_readded[0].last_read_seq, 0);
        assert_eq!(bob_readded[0].unread_count, 1);

        store.shutdown().await;
    }

    // Reopen from disk and verify group metadata + messages persisted cleanly.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    let conv = reopened.get_conversation(group.id).await.unwrap().unwrap();
    assert_eq!(conv.kind, ConversationKind::Group);
    assert_eq!(conv.name.as_deref(), Some("Launch Squad v2"));
    assert_eq!(conv.creator_id, Some(alice.id));
    assert_eq!(conv.members.len(), 4);
    assert_eq!(conv.last_seq, 2);
    reopened.shutdown().await;
}

#[tokio::test]
async fn group_history_visibility_and_member_cutoff_persistence() {
    use messenger_server::models::AttachmentMeta;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("group_visibility.db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    let charlie = make_user("charlie");

    let mut initial_members = vec![alice.id, bob.id];
    initial_members.sort();
    let group = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Group,
        direct_key: None,
        name: Some("Private Launch".into()),
        creator_id: Some(alice.id),
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members: initial_members.clone(),
        last_seq: 0,
        created_at: utc_now_micros(),
    };

    let pre_att_id = Uuid::new_v4();
    let pre_att = AttachmentMeta {
        id: pre_att_id,
        conversation_id: group.id,
        uploader_id: alice.id,
        content_type: "image/png".into(),
        filename: "before.png".into(),
        byte_size: 16,
        sha256: "deadbeef".into(),
        created_at: utc_now_micros(),
    };
    let post_att_id = Uuid::new_v4();
    let post_att = AttachmentMeta {
        id: post_att_id,
        conversation_id: group.id,
        uploader_id: bob.id,
        content_type: "image/png".into(),
        filename: "after.png".into(),
        byte_size: 24,
        sha256: "cafebabe".into(),
        created_at: utc_now_micros(),
    };

    let make_group_msg = |seq: i64, sender_id: Uuid, body: &str, att: Option<AttachmentMeta>| Message {
        id: Uuid::new_v4(),
        conversation_id: group.id,
        seq,
        sender_id,
        recipient_id: None,
        content_type: "text/plain".into(),
        body: body.into(),
        attachment: att,
        created_at: utc_now_micros(),
        delivered_at: None,
    };

    let msg1 = make_group_msg(1, alice.id, "pre-1", None);
    let msg2 = make_group_msg(2, alice.id, "pre-2-img", Some(pre_att));
    let msg3 = make_group_msg(3, bob.id, "pre-3", None);
    let msg4 = make_group_msg(4, alice.id, "post-4", None);
    let msg5 = make_group_msg(5, bob.id, "post-5-img", Some(post_att));

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        for u in [&alice, &bob, &charlie] {
            store.put_user(u.clone()).await.unwrap();
        }
        store.put_conversation(group.clone()).await.unwrap();
        store.put_message(msg1.clone()).await.unwrap();
        store.put_message(msg2.clone()).await.unwrap();
        store.put_message(msg3.clone()).await.unwrap();

        // Add charlie at seq 3 with history hidden (visible_from_seq = 3).
        let mut with_charlie = store.get_conversation(group.id).await.unwrap().unwrap();
        with_charlie.members.push(charlie.id);
        with_charlie.members.sort();
        store
            .add_conversation_member(with_charlie.clone(), charlie.id, 3, 1)
            .await
            .unwrap();

        assert_eq!(
            store
                .get_member_visible_from_seq(group.id, charlie.id)
                .await
                .unwrap(),
            Some(3)
        );
        assert_eq!(
            store
                .get_read_cursor(group.id, charlie.id)
                .await
                .unwrap()
                .unwrap()
                .last_read_seq,
            3
        );
        assert!(
            store
                .list_messages_for_user(group.id, charlie.id, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .list_messages_before_for_user(group.id, charlie.id, 10, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let charlie_sum = store
            .list_user_conversation_summaries(charlie.id)
            .await
            .unwrap();
        assert_eq!(charlie_sum.len(), 1);
        assert_eq!(charlie_sum[0].last_message, None);
        assert_eq!(charlie_sum[0].unread_count, 0);
        assert_eq!(charlie_sum[0].last_read_seq, 3);
        assert_eq!(
            store
                .get_attachment_max_message_seq(group.id, pre_att_id)
                .await
                .unwrap(),
            Some(2)
        );

        // Send post-join messages 4 and 5: charlie sees only [4, 5].
        store.put_message(msg4.clone()).await.unwrap();
        store.put_message(msg5.clone()).await.unwrap();

        let charlie_after = store
            .list_messages_for_user(group.id, charlie.id, 0, 10)
            .await
            .unwrap();
        assert_eq!(
            charlie_after.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![4, 5]
        );
        let charlie_before = store
            .list_messages_before_for_user(group.id, charlie.id, 5, 10)
            .await
            .unwrap();
        assert_eq!(
            charlie_before.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![4]
        );
        let charlie_sum = store
            .list_user_conversation_summaries(charlie.id)
            .await
            .unwrap();
        assert_eq!(charlie_sum[0].last_message.as_ref().map(|m| m.seq), Some(5));
        assert_eq!(charlie_sum[0].unread_count, 2);
        assert_eq!(
            store
                .get_attachment_max_message_seq(group.id, post_att_id)
                .await
                .unwrap(),
            Some(5)
        );

        // Removing charlie clears visible_from_seq; re-adding with visible_from_seq = 0 reveals all 5.
        let mut without_charlie = store.get_conversation(group.id).await.unwrap().unwrap();
        without_charlie.members.retain(|&id| id != charlie.id);
        store
            .remove_conversation_member(without_charlie.clone(), charlie.id, Vec::new())
            .await
            .unwrap();
        assert_eq!(
            store
                .get_member_visible_from_seq(group.id, charlie.id)
                .await
                .unwrap(),
            None
        );
        assert!(
            store
                .list_all_member_visibilities()
                .await
                .unwrap()
                .iter()
                .all(|v| v.user_id != charlie.id)
        );

        let mut readded = without_charlie.clone();
        readded.share_history_with_new_members = true;
        readded.members.push(charlie.id);
        readded.members.sort();
        store
            .add_conversation_member(readded.clone(), charlie.id, 0, 1)
            .await
            .unwrap();

        assert_eq!(
            store
                .get_member_visible_from_seq(group.id, charlie.id)
                .await
                .unwrap(),
            Some(0)
        );
        let charlie_all = store
            .list_messages_for_user(group.id, charlie.id, 0, 10)
            .await
            .unwrap();
        assert_eq!(
            charlie_all.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        let charlie_sum = store
            .list_user_conversation_summaries(charlie.id)
            .await
            .unwrap();
        assert_eq!(charlie_sum[0].unread_count, 5);
        assert_eq!(charlie_sum[0].last_read_seq, 0);

        store.shutdown().await;
    }

    // Reopen from disk and verify share_history_with_new_members & visibility persisted cleanly.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    let conv = reopened.get_conversation(group.id).await.unwrap().unwrap();
    assert!(conv.share_history_with_new_members);
    assert_eq!(
        reopened
            .get_member_visible_from_seq(group.id, charlie.id)
            .await
            .unwrap(),
        Some(0)
    );
    reopened.shutdown().await;

    // Pre-v6 Conversation JSON (without `share_history_with_new_members`) deserializes safely as false.
    let legacy_json = serde_json::json!({
        "id": Uuid::new_v4(),
        "kind": "group",
        "direct_key": null,
        "name": "Legacy Group",
        "creator_id": alice.id,
        "members": [alice.id, bob.id],
        "last_seq": 1,
        "created_at": "2026-01-01T00:00:00Z"
    });
    let parsed: Conversation = serde_json::from_value(legacy_json).unwrap();
    assert!(!parsed.share_history_with_new_members);
}

#[tokio::test]
async fn custom_db_attachment_max_seq_sentinel_zero_and_linking() {
    use messenger_server::models::{Attachment, AttachmentMeta, sha256_hex};

    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("att_sentinel.db");
    let store = CustomDbStore::open(&db_path).expect("open custom db");

    let alice = User {
        id: Uuid::new_v4(),
        username: "alice".into(),
        created_at: utc_now_micros(),
    };
    let bob = User {
        id: Uuid::new_v4(),
        username: "bob".into(),
        created_at: utc_now_micros(),
    };
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();

    let conv = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Direct,
        direct_key: Some(direct_conversation_key(alice.id, bob.id)),
        name: None,
        creator_id: None,
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members: vec![alice.id, bob.id],
        last_seq: 1_000_000, // Large last_seq ensures O(1) sentinel avoids scanning.
        created_at: utc_now_micros(),
    };
    store.put_conversation(conv.clone()).await.unwrap();

    let png = b"\x89PNG\r\n\x1a\nsentinel-test".to_vec();
    let att = Attachment {
        meta: AttachmentMeta {
            id: Uuid::new_v4(),
            conversation_id: conv.id,
            uploader_id: alice.id,
            content_type: "image/png".into(),
            filename: "unattached.png".into(),
            byte_size: png.len() as i64,
            sha256: sha256_hex(&png),
            created_at: utc_now_micros(),
        },
        data: png,
    };

    // 1. Uploading an attachment seeds sentinel `"0"` in `att_msg_max_seq:{conv_id}:{att_id}`.
    store.put_attachment(att.clone()).await.unwrap();
    let sentinel_key = format!("att_msg_max_seq:{}:{}", conv.id, att.meta.id);
    assert_eq!(
        store.debug_get_raw_key(sentinel_key.clone()).await.unwrap(),
        Some(b"0".to_vec()),
        "put_attachment must seed sentinel 0"
    );

    // 2. Unattached lookup short-circuits on sentinel 0 in O(1) and returns Ok(None).
    assert_eq!(
        store
            .get_attachment_max_message_seq(conv.id, att.meta.id)
            .await
            .unwrap(),
        None
    );

    // 3. Linking the attachment in a message overwrites sentinel 0 with the message's positive seq.
    let msg = Message {
        id: Uuid::new_v4(),
        conversation_id: conv.id,
        seq: 42,
        sender_id: alice.id,
        recipient_id: Some(bob.id),
        content_type: "image/png".into(),
        body: String::new(),
        attachment: Some(att.meta.clone()),
        created_at: utc_now_micros(),
        delivered_at: None,
    };
    store.put_message(msg).await.unwrap();
    assert_eq!(
        store.debug_get_raw_key(sentinel_key.clone()).await.unwrap(),
        Some(b"42".to_vec())
    );
    assert_eq!(
        store
            .get_attachment_max_message_seq(conv.id, att.meta.id)
            .await
            .unwrap(),
        Some(42)
    );

    // 4. Replaying put_attachment (e.g. resumed backfill) never clobbers a positive seq back to 0.
    store.put_attachment(att.clone()).await.unwrap();
    assert_eq!(
        store
            .get_attachment_max_message_seq(conv.id, att.meta.id)
            .await
            .unwrap(),
        Some(42)
    );

    store.shutdown().await;
}

// ---------------------------------------------------------------------------
// db-engine v0.2 (Format v2) features: v1 rejection, O_NOFOLLOW, compaction,
// torn-tail crash recovery, pointer-based latest msg, concurrent reads/writes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_legacy_format_v1_file_with_actionable_error() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy_v1.db");
    std::fs::write(&db_path, b"DBKV\x01\x00\x00\x00").expect("write legacy v1 header");

    let err = CustomDbStore::open(&db_path).expect_err("legacy Format v1 file must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("Format v1") && msg.contains("Format v2") && msg.contains("PostgreSQL"),
        "expected actionable v1-incompatibility message, got: {msg}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlink_database_path() {
    let dir = tempdir().expect("tempdir");
    let real_path = dir.path().join("real.db");
    let link_path = dir.path().join("link.db");
    std::fs::write(&real_path, b"").expect("create target file");
    std::os::unix::fs::symlink(&real_path, &link_path).expect("create symlink");

    let err = CustomDbStore::open(&link_path).expect_err("symlink database path must be refused");
    assert!(
        matches!(err, StorageError::CustomDb(_)),
        "expected CustomDb error for symlink path, got: {err:?}"
    );
}

#[tokio::test]
async fn pointer_based_latest_message_and_no_legacy_global_indexes() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("v2_layout.db");
    let store = CustomDbStore::open(&db_path).expect("open custom db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();

    let session_now = utc_now_micros();
    let session = Session {
        id: Uuid::new_v4(),
        token: Uuid::new_v4().to_string(),
        user_id: alice.id,
        user_agent: None,
        created_at: session_now,
        last_seen_at: session_now,
        expires_at: None,
    };
    store.put_session(session).await.unwrap();

    let conv = make_conversation(alice.id, bob.id);
    store.put_conversation(conv.clone()).await.unwrap();

    let msg = make_message(&conv, alice.id, bob.id, 1);
    store.put_message(msg.clone()).await.unwrap();

    // Legacy global JSON indexes must no longer be written in Format v2.
    for legacy_key in [
        "users:index",
        "sessions:index",
        "convs:index",
        "attachments:index",
    ] {
        assert_eq!(
            store.debug_get_raw_key(legacy_key.into()).await.unwrap(),
            None,
            "legacy global index '{legacy_key}' should not exist"
        );
    }

    // `conv_latest_msg:{conv_id}` must store only the 36-byte message UUID pointer.
    let latest_raw = store
        .debug_get_raw_key(format!("conv_latest_msg:{}", conv.id))
        .await
        .unwrap()
        .expect("conv_latest_msg key must exist");
    assert_eq!(latest_raw.len(), 36);
    assert_eq!(latest_raw, msg.id.to_string().as_bytes());

    // Marking the message delivered updates `msg:{id}` and is automatically reflected
    // in conversation summaries via the pointer lookup.
    let delivered_at = utc_now_micros();
    store
        .mark_message_delivered(msg.id, delivered_at)
        .await
        .unwrap();
    let summaries = store.list_user_conversation_summaries(bob.id).await.unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(
        summaries[0].last_message.as_ref().and_then(|m| m.delivered_at),
        Some(delivered_at)
    );

    store.shutdown().await;
}

#[tokio::test]
async fn online_compact_reclaims_dead_bytes_and_preserves_all_live_data() {
    use messenger_server::models::{Attachment, AttachmentMeta, ReadCursor, sha256_hex};

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("compact.db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    let conv = make_conversation(alice.id, bob.id);
    let kept_now = utc_now_micros();
    let kept_session = Session {
        id: Uuid::new_v4(),
        token: "kept-session-token".into(),
        user_id: alice.id,
        user_agent: None,
        created_at: kept_now,
        last_seen_at: kept_now,
        expires_at: None,
    };
    let png = b"\x89PNG\r\n\x1a\ncompact-attachment-payload".to_vec();
    let att = Attachment {
        meta: AttachmentMeta {
            id: Uuid::new_v4(),
            conversation_id: conv.id,
            uploader_id: alice.id,
            content_type: "image/png".into(),
            filename: "compact.png".into(),
            byte_size: png.len() as i64,
            sha256: sha256_hex(&png),
            created_at: utc_now_micros(),
        },
        data: png.clone(),
    };
    let msg1 = make_message(&conv, alice.id, bob.id, 1);
    let msg2 = make_message(&conv, bob.id, alice.id, 2);

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        store.put_user(alice.clone()).await.unwrap();
        store.put_user(bob.clone()).await.unwrap();
        store.put_session(kept_session.clone()).await.unwrap();
        store.put_conversation(conv.clone()).await.unwrap();
        store.put_attachment(att.clone()).await.unwrap();
        store.put_message(msg1.clone()).await.unwrap();
        store.put_message(msg2.clone()).await.unwrap();

        // Accumulate obsolete records & tombstones via repeated updates and deletes.
        for i in 0..40 {
            let tmp_tok = format!("ephemeral-session-{i:03}-{}", "x".repeat(64));
            let tmp_now = utc_now_micros();
            store
                .put_session(Session {
                    id: Uuid::new_v4(),
                    token: tmp_tok.clone(),
                    user_id: bob.id,
                    user_agent: None,
                    created_at: tmp_now,
                    last_seen_at: tmp_now,
                    expires_at: None,
                })
                .await
                .unwrap();
            store.delete_session(tmp_tok).await.unwrap();
        }
        store
            .put_read_cursor(ReadCursor {
                conversation_id: conv.id,
                user_id: alice.id,
                last_read_seq: 1,
            })
            .await
            .unwrap();
        store
            .put_read_cursor(ReadCursor {
                conversation_id: conv.id,
                user_id: alice.id,
                last_read_seq: 2,
            })
            .await
            .unwrap();

        let before = store.stats().expect("stats before compact");
        assert!(before.dead_bytes > 0, "expected dead bytes before compaction");
        assert_eq!(store.compactions(), 0);

        let report = store.compact().await.expect("online compact");
        assert!(
            report.bytes_after < report.bytes_before,
            "compaction must shrink file: before={}, after={}",
            report.bytes_before,
            report.bytes_after
        );
        assert_eq!(store.compactions(), 1);

        let after = store.stats().expect("stats after compact");
        assert_eq!(after.live_keys, report.live_keys);
        assert_eq!(after.file_bytes, report.bytes_after);
        assert!(
            after.dead_bytes < before.dead_bytes,
            "dead bytes must drop after compaction: before={}, after={}",
            before.dead_bytes,
            after.dead_bytes
        );

        // Verify 100% of live data is intact immediately after compaction.
        assert_eq!(store.list_users().await.unwrap().len(), 2);
        assert_eq!(store.list_sessions().await.unwrap(), vec![kept_session.clone()]);
        assert_eq!(store.list_messages(conv.id, 0, 10).await.unwrap(), vec![msg1.clone(), msg2.clone()]);
        assert_eq!(store.get_attachment(att.meta.id).await.unwrap(), Some(att.clone()));
        assert_eq!(
            store.get_read_cursor(conv.id, alice.id).await.unwrap().unwrap().last_read_seq,
            2
        );

        store.shutdown().await;
    }

    // Reopen from disk and confirm compacted file loads cleanly with all live data intact.
    let reopened = CustomDbStore::open(&db_path).expect("reopen compacted db");
    assert_eq!(reopened.list_users().await.unwrap().len(), 2);
    assert_eq!(reopened.list_sessions().await.unwrap(), vec![kept_session]);
    assert_eq!(reopened.list_messages(conv.id, 0, 10).await.unwrap(), vec![msg1, msg2]);
    assert_eq!(reopened.get_attachment(att.meta.id).await.unwrap(), Some(att));
    reopened.shutdown().await;
}

#[tokio::test]
async fn torn_tail_crash_recovery_preserves_committed_records() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("torn_tail.db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    let conv = make_conversation(alice.id, bob.id);
    let msg1 = make_message(&conv, alice.id, bob.id, 1);
    let msg2 = make_message(&conv, bob.id, alice.id, 2);

    let len_after_msg1 = {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        store.put_user(alice.clone()).await.unwrap();
        store.put_user(bob.clone()).await.unwrap();
        store.put_conversation(conv.clone()).await.unwrap();
        store.put_message(msg1.clone()).await.unwrap();
        store.shutdown().await;
        std::fs::metadata(&db_path).expect("stat after msg1").len()
    };

    // Commit msg2 cleanly, then truncate the file halfway through msg2's frame
    // to simulate power loss mid-write of an atomic WriteBatch.
    let torn_len = {
        let store = CustomDbStore::open(&db_path).expect("reopen to write msg2");
        store.put_message(msg2.clone()).await.unwrap();
        store.shutdown().await;
        let len_after_msg2 = std::fs::metadata(&db_path).expect("stat after msg2").len();
        assert!(len_after_msg2 > len_after_msg1 + 16);
        let partial_bytes = (len_after_msg2 - len_after_msg1) / 2;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&db_path)
            .expect("open for truncate");
        f.set_len(len_after_msg1 + partial_bytes)
            .expect("truncate mid-frame");
        f.sync_data().expect("sync truncated file");
        partial_bytes
    };

    let recovered = CustomDbStore::open(&db_path).expect("open with torn-tail recovery");
    let stats = recovered.stats().expect("stats after recovery");
    assert_eq!(
        stats.recovered_bytes, torn_len,
        "recovered_bytes must match truncated torn tail length"
    );

    // All previously committed records remain intact and the torn msg2 batch is completely rolled back.
    assert_eq!(recovered.get_user_by_id(alice.id).await.unwrap(), Some(alice.clone()));
    assert_eq!(recovered.get_user_by_id(bob.id).await.unwrap(), Some(bob.clone()));
    assert_eq!(recovered.get_message(msg2.id).await.unwrap(), None);
    assert_eq!(recovered.list_messages(conv.id, 0, 10).await.unwrap(), vec![msg1.clone()]);

    // Subsequent writes succeed and persist cleanly across reopen.
    recovered.put_message(msg2.clone()).await.unwrap();
    recovered.shutdown().await;

    let reopened = CustomDbStore::open(&db_path).expect("reopen after recovery + write");
    assert_eq!(reopened.stats().unwrap().recovered_bytes, 0);
    assert_eq!(
        reopened.list_messages(conv.id, 0, 10).await.unwrap(),
        vec![msg1, msg2]
    );
    reopened.shutdown().await;
}

#[tokio::test]
async fn concurrent_parallel_reads_alongside_concurrent_writes() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent_rw.db");
    let store = CustomDbStore::open(&db_path).expect("open custom db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();
    let conv = make_conversation(alice.id, bob.id);
    store.put_conversation(conv.clone()).await.unwrap();
    store
        .put_message(make_message(&conv, alice.id, bob.id, 1))
        .await
        .unwrap();

    let mut handles = Vec::new();

    // 8 parallel reader tasks exercising concurrent `Arc<Engine>` pread lookups & prefix scans.
    for _ in 0..8 {
        let s = store.clone();
        let aid = alice.id;
        let bid = bob.id;
        let cid = conv.id;
        handles.push(tokio::spawn(async move {
            for _ in 0..40 {
                assert_eq!(s.get_user_by_id(aid).await.unwrap().unwrap().id, aid);
                assert!(s.list_users().await.unwrap().len() >= 2);
                assert!(s.get_conversation(cid).await.unwrap().is_some());
                assert!(!s.list_messages(cid, 0, 100).await.unwrap().is_empty());
                assert!(!s.list_user_conversation_summaries(bid).await.unwrap().is_empty());
                assert!(s.stats().unwrap().live_keys > 0);
            }
        }));
    }

    // 4 parallel writer tasks + an online compaction running alongside readers.
    for w in 0..4usize {
        let s = store.clone();
        let c = conv.clone();
        let aid = alice.id;
        let bid = bob.id;
        handles.push(tokio::spawn(async move {
            for j in 0..10usize {
                let seq = (w * 10 + j + 2) as i64;
                s.put_message(make_message(&c, aid, bid, seq))
                    .await
                    .unwrap();
                let tok = format!("concurrent-session-{w}-{j}");
                let tok_now = utc_now_micros();
                s.put_session(Session {
                    id: Uuid::new_v4(),
                    token: tok.clone(),
                    user_id: aid,
                    user_agent: None,
                    created_at: tok_now,
                    last_seen_at: tok_now,
                    expires_at: None,
                })
                .await
                .unwrap();
                if j % 2 == 0 {
                    s.delete_session(tok).await.unwrap();
                }
            }
            if w == 0 {
                s.compact().await.unwrap();
            }
        }));
    }

    for h in handles {
        h.await.expect("concurrent task must complete with 0 errors");
    }

    let all_msgs = store.list_messages(conv.id, 0, 100).await.unwrap();
    assert_eq!(all_msgs.len(), 41);
    assert_eq!(store.list_sessions().await.unwrap().len(), 20);
    assert!(store.compactions() >= 1);

    store.shutdown().await;
}

#[tokio::test]
async fn put_conversation_sorts_and_deduplicates_members() {
    let dir = tempdir().expect("tempdir");
    let store = CustomDbStore::open(dir.path().join("dedup.db")).expect("open");

    let alice = make_user("alice");
    let bob = make_user("bob");
    store.put_user(alice.clone()).await.unwrap();
    store.put_user(bob.clone()).await.unwrap();

    let mut conv = make_conversation(alice.id, bob.id);
    conv.members = vec![bob.id, alice.id, bob.id, alice.id];
    store.put_conversation(conv.clone()).await.unwrap();

    let stored = store.get_conversation(conv.id).await.unwrap().unwrap();
    let mut expected = vec![alice.id, bob.id];
    expected.sort();
    assert_eq!(stored.members, expected);
    store.shutdown().await;
}

// ---------------------------------------------------------------------------
// Phase 2: Session management, sanitization, redaction, hub & cookie helpers
// ---------------------------------------------------------------------------

#[test]
fn sanitize_user_agent_strips_control_bidi_and_caps_utf8_bytes() {
    use messenger_server::models::{MAX_USER_AGENT_BYTES, sanitize_user_agent};

    assert_eq!(sanitize_user_agent(None), None);
    assert_eq!(sanitize_user_agent(Some("")), None);
    assert_eq!(sanitize_user_agent(Some("   \t\r\n  ")), None);
    assert_eq!(
        sanitize_user_agent(Some("\u{202E}\u{2066}\u{200B}\u{FEFF}\x00\x07")),
        None
    );

    // Strips NUL, C0/C1 control chars, BiDi overrides/isolates, line separators; collapses tabs/newlines/spaces.
    let dirty = "  Mozilla/5.0\t(X11;\r\nLinux\x07\x00 \u{202E}evil\u{2066}\u{2069}\u{2028}x86_64)   Chrome/120  ";
    let clean = sanitize_user_agent(Some(dirty)).expect("non-empty sanitized UA");
    assert_eq!(clean, "Mozilla/5.0 (X11; Linux evilx86_64) Chrome/120");
    assert!(!clean.chars().any(|c| c.is_control()));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\u{2066}'));
    assert!(!clean.contains('\u{2069}'));
    assert!(!clean.contains('\u{2028}'));

    // Caps at MAX_USER_AGENT_BYTES on a valid UTF-8 boundary (multi-byte chars never split).
    let long_ascii = "A".repeat(MAX_USER_AGENT_BYTES + 100);
    let capped_ascii = sanitize_user_agent(Some(&long_ascii)).unwrap();
    assert_eq!(capped_ascii.len(), MAX_USER_AGENT_BYTES);

    let long_utf8 = format!("{}🚀{}", "a".repeat(MAX_USER_AGENT_BYTES - 2), "tail");
    let capped_utf8 = sanitize_user_agent(Some(&long_utf8)).unwrap();
    assert!(capped_utf8.len() <= MAX_USER_AGENT_BYTES);
    assert_eq!(capped_utf8, "a".repeat(MAX_USER_AGENT_BYTES - 2));
}

#[test]
fn session_debug_and_session_info_never_leak_token_or_hash() {
    use messenger_server::crypto;
    use messenger_server::routes::ChangePasswordResponse;

    let raw_token = crypto::generate_session_token();
    let token_hash = crypto::hash_session_token(&raw_token);
    let now = utc_now_micros();
    let session = Session {
        id: Uuid::new_v4(),
        token: token_hash.clone(),
        user_id: Uuid::new_v4(),
        user_agent: Some("messenger-cli/0.1".into()),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };

    let dbg = format!("{session:?}");
    assert!(!dbg.contains(&raw_token));
    assert!(!dbg.contains(&token_hash));
    assert!(dbg.contains("[REDACTED]"));

    let info_current = session.to_info(&token_hash);
    assert!(info_current.is_current);
    assert_eq!(info_current.id, session.id);
    assert_eq!(info_current.user_agent.as_deref(), Some("messenger-cli/0.1"));

    let info_other = session.to_info("different-hash");
    assert!(!info_other.is_current);

    let json_val = serde_json::to_value(&info_current).unwrap();
    let json_str = serde_json::to_string(&info_current).unwrap();
    assert!(json_val.get("token").is_none());
    assert!(json_val.get("token_hash").is_none());
    assert!(!json_str.contains(&raw_token));
    assert!(!json_str.contains(&token_hash));

    let cp_resp = ChangePasswordResponse {
        revoked_sessions: 2,
        session_rotated: true,
        token: Some(raw_token.clone()),
    };
    let cp_dbg = format!("{cp_resp:?}");
    assert!(!cp_dbg.contains(&raw_token));
    assert!(cp_dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn custom_db_session_inventory_touch_batch_delete_and_idle_sweep() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("sessions_phase2.db");

    let alice = make_user("alice");
    let bob = make_user("bob");
    let now = utc_now_micros();

    let s_old = Session {
        id: Uuid::new_v4(),
        token: "hash-alice-old".into(),
        user_id: alice.id,
        user_agent: Some("Desktop/1.0".into()),
        created_at: now - time::Duration::days(10),
        last_seen_at: now - time::Duration::days(9),
        expires_at: Some(now + time::Duration::days(20)),
    };
    let s_mid = Session {
        id: Uuid::new_v4(),
        token: "hash-alice-mid".into(),
        user_id: alice.id,
        user_agent: Some("Laptop/2.0".into()),
        created_at: now - time::Duration::days(2),
        last_seen_at: now - time::Duration::hours(2),
        expires_at: Some(now + time::Duration::days(28)),
    };
    let s_new = Session {
        id: Uuid::new_v4(),
        token: "hash-alice-new".into(),
        user_id: alice.id,
        user_agent: Some("Phone/3.0".into()),
        created_at: now - time::Duration::minutes(10),
        last_seen_at: now - time::Duration::minutes(10),
        expires_at: Some(now + time::Duration::days(30)),
    };
    let s_abs_expired = Session {
        id: Uuid::new_v4(),
        token: "hash-alice-abs-exp".into(),
        user_id: alice.id,
        user_agent: None,
        created_at: now - time::Duration::days(31),
        last_seen_at: now - time::Duration::hours(1),
        expires_at: Some(now - time::Duration::seconds(1)),
    };
    let s_bob = Session {
        id: Uuid::new_v4(),
        token: "hash-bob-active".into(),
        user_id: bob.id,
        user_agent: Some("BobClient/1.0".into()),
        created_at: now - time::Duration::hours(1),
        last_seen_at: now - time::Duration::hours(1),
        expires_at: Some(now + time::Duration::days(29)),
    };

    {
        let store = CustomDbStore::open(&db_path).expect("open custom db");
        store.put_user(alice.clone()).await.unwrap();
        store.put_user(bob.clone()).await.unwrap();
        for s in [&s_old, &s_mid, &s_new, &s_abs_expired, &s_bob] {
            store.put_session(s.clone()).await.unwrap();
        }

        // `list_user_sessions` filters to the user and sorts newest-first (`created_at DESC`).
        let alice_sessions = store.list_user_sessions(alice.id).await.unwrap();
        let alice_ids: Vec<Uuid> = alice_sessions.iter().map(|s| s.id).collect();
        assert_eq!(
            alice_ids,
            vec![s_new.id, s_mid.id, s_old.id, s_abs_expired.id]
        );
        let bob_sessions = store.list_user_sessions(bob.id).await.unwrap();
        assert_eq!(bob_sessions.len(), 1);
        assert_eq!(bob_sessions[0].id, s_bob.id);

        // `touch_session` monotonically advances `last_seen_at` and never regresses it.
        let advanced = now;
        store
            .touch_session(s_mid.token.clone(), advanced)
            .await
            .unwrap();
        let touched = store
            .get_session(s_mid.token.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(touched.last_seen_at, advanced);

        let regressed = now - time::Duration::hours(5);
        store
            .touch_session(s_mid.token.clone(), regressed)
            .await
            .unwrap();
        let after_regress = store
            .get_session(s_mid.token.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after_regress.last_seen_at, advanced,
            "touch_session must never regress last_seen_at"
        );

        // `delete_expired_sessions` sweeps both absolute-expired and idle-expired sessions.
        let idle_cutoff = now - time::Duration::days(7);
        let swept = store
            .delete_expired_sessions(now, Some(idle_cutoff))
            .await
            .unwrap();
        assert_eq!(swept, 2, "expected s_old (idle) and s_abs_expired (abs) swept");
        assert!(store.get_session(s_old.token.clone()).await.unwrap().is_none());
        assert!(
            store
                .get_session(s_abs_expired.token.clone())
                .await
                .unwrap()
                .is_none()
        );
        let remaining_alice: Vec<Uuid> = store
            .list_user_sessions(alice.id)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(remaining_alice, vec![s_new.id, s_mid.id]);

        // `delete_sessions` batch-deletes matching session records.
        store
            .delete_sessions(vec![s_mid.token.clone()])
            .await
            .unwrap();
        let after_batch: Vec<Uuid> = store
            .list_user_sessions(alice.id)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(after_batch, vec![s_new.id]);
        assert_eq!(store.list_user_sessions(bob.id).await.unwrap().len(), 1);

        // `touch_session` returns NotFound when the session is unexpectedly missing.
        let missing_touch = store
            .touch_session("nonexistent-session-token".into(), now)
            .await;
        assert!(
            matches!(missing_touch, Err(messenger_server::storage::StorageError::NotFound(_))),
            "expected NotFound for missing session touch, got {missing_touch:?}"
        );

        store.shutdown().await;
    }

    // Reopen from disk and confirm session state + indexes persisted cleanly.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    let alice_after = reopened.list_user_sessions(alice.id).await.unwrap();
    assert_eq!(alice_after.len(), 1);
    assert_eq!(alice_after[0].id, s_new.id);
    assert_eq!(reopened.list_user_sessions(bob.id).await.unwrap().len(), 1);
    reopened.shutdown().await;
}

#[tokio::test]
async fn custom_db_sync_sessions_v7_handles_raw_pre_v7_json_and_is_idempotent() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("sync_v7.db");

    let alice = make_user("alice");
    let now = utc_now_micros();
    let created_at = now - time::Duration::hours(2);
    let expires_at = now + time::Duration::days(29);

    // Seed a raw pre-v7 JSON session directly in db-engine (no `id`, `user_agent`, or `last_seen_at`).
    {
        let engine = db_engine::Engine::open(&db_path).expect("open raw db-engine");
        let legacy_json = serde_json::json!({
            "token": "legacy-pre-v7-hash",
            "user_id": alice.id,
            "created_at": created_at.format(&time::format_description::well_known::Rfc3339).unwrap(),
            "expires_at": expires_at.format(&time::format_description::well_known::Rfc3339).unwrap(),
        });
        engine
            .set(
                b"session:legacy-pre-v7-hash",
                &serde_json::to_vec(&legacy_json).unwrap(),
            )
            .expect("write raw pre-v7 session");
    }

    let store = CustomDbStore::open(&db_path).expect("open");
    store.put_user(alice.clone()).await.unwrap();
    assert!(!store.is_session_v7_migrated().await.unwrap());

    let canonical_pg = Session {
        id: Uuid::new_v4(),
        token: "legacy-pre-v7-hash".into(),
        user_id: alice.id,
        user_agent: None,
        created_at,
        last_seen_at: created_at,
        expires_at: Some(expires_at),
    };

    let synced = store
        .sync_sessions_for_migration_v7(vec![canonical_pg.clone()])
        .await
        .unwrap();
    assert_eq!(synced, 1);
    assert!(store.is_session_v7_migrated().await.unwrap());
    assert_eq!(
        store.get_session("legacy-pre-v7-hash".into()).await.unwrap(),
        Some(canonical_pg.clone())
    );
    assert_eq!(
        store.list_user_sessions(alice.id).await.unwrap(),
        vec![canonical_pg.clone()]
    );

    // Second call is a no-op because `meta:session_v7_migrated` is recorded.
    let synced_again = store.sync_sessions_for_migration_v7(vec![]).await.unwrap();
    assert_eq!(synced_again, 0);
    assert_eq!(
        store.get_session("legacy-pre-v7-hash".into()).await.unwrap(),
        Some(canonical_pg)
    );
    store.shutdown().await;
}

#[tokio::test]
async fn custom_db_atomic_change_password_updates_hash_and_rotates_sessions() {
    use messenger_server::models::UserCredentials;

    let dir = tempdir().expect("tempdir");
    let store = CustomDbStore::open(dir.path().join("change_pw.db")).expect("open");
    let alice = make_user("alice");
    let bob = make_user("bob");
    store
        .put_user_credentials(UserCredentials {
            user: alice.clone(),
            password_hash: Some("old-hash".into()),
        })
        .await
        .unwrap();
    store
        .put_user_credentials(UserCredentials {
            user: bob.clone(),
            password_hash: Some("bob-hash".into()),
        })
        .await
        .unwrap();

    let now = utc_now_micros();
    let old_a1 = Session {
        id: Uuid::new_v4(),
        token: "alice-old-1".into(),
        user_id: alice.id,
        user_agent: None,
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };
    let old_a2 = Session {
        id: Uuid::new_v4(),
        token: "alice-old-2".into(),
        user_id: alice.id,
        user_agent: None,
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };
    let bob_sess = Session {
        id: Uuid::new_v4(),
        token: "bob-keep".into(),
        user_id: bob.id,
        user_agent: None,
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };
    store.put_session(old_a1.clone()).await.unwrap();
    store.put_session(old_a2.clone()).await.unwrap();
    store.put_session(bob_sess.clone()).await.unwrap();

    let rotated = Session {
        id: Uuid::new_v4(),
        token: "alice-rotated".into(),
        user_id: alice.id,
        user_agent: Some("NewClient/1.0".into()),
        created_at: now,
        last_seen_at: now,
        expires_at: Some(now + time::Duration::days(30)),
    };

    store
        .change_password(
            alice.id,
            "new-hash".into(),
            vec![old_a1.token.clone(), old_a2.token.clone()],
            Some(rotated.clone()),
        )
        .await
        .unwrap();

    let creds = store
        .get_user_credentials_by_username("alice".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(creds.password_hash.as_deref(), Some("new-hash"));
    assert!(store.get_session(old_a1.token).await.unwrap().is_none());
    assert!(store.get_session(old_a2.token).await.unwrap().is_none());
    assert_eq!(
        store.get_session(rotated.token.clone()).await.unwrap(),
        Some(rotated.clone())
    );
    assert_eq!(
        store.get_session(bob_sess.token.clone()).await.unwrap(),
        Some(bob_sess)
    );

    // Missing user returns NotFound.
    let err = store
        .change_password(Uuid::new_v4(), "x".into(), vec![], None)
        .await;
    assert!(matches!(
        err,
        Err(messenger_server::storage::StorageError::NotFound(_))
    ));
    store.shutdown().await;
}

#[test]
fn connection_hub_disconnect_user_and_except_session() {
    let hub = ConnectionHub::new();
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();

    let (a1, _rx_a1, sh_a1) = hub.register_with_session(alice, "sess-keep");
    let (_a2, _rx_a2, sh_a2) = hub.register_with_session(alice, "sess-drop-1");
    let (_a3, _rx_a3, sh_a3) = hub.register_with_session(alice, "sess-drop-2");
    let (b1, _rx_b1, sh_b1) = hub.register_with_session(bob, "bob-sess");

    let dropped = hub.disconnect_user_except_session(alice, "sess-keep");
    assert_eq!(dropped, 2);
    assert!(!*sh_a1.borrow(), "kept session must remain open");
    assert!(*sh_a2.borrow(), "non-kept session 1 must shut down");
    assert!(*sh_a3.borrow(), "non-kept session 2 must shut down");
    assert!(!*sh_b1.borrow(), "bob's session must be unaffected");
    assert!(hub.is_online(alice));
    assert!(hub.is_online(bob));

    let dropped_all_alice = hub.disconnect_user(alice);
    assert_eq!(dropped_all_alice, 1);
    assert!(*sh_a1.borrow());
    assert!(!hub.is_online(alice));
    assert!(hub.is_online(bob));

    hub.unregister(alice, a1);
    hub.unregister(bob, b1);
    assert!(!hub.is_online(bob));
}

#[test]
fn extract_bearer_and_cookie_tokens_fail_closed_strictly() {
    use axum::http::header::{AUTHORIZATION, COOKIE};
    use axum::http::{HeaderMap, HeaderValue};
    use messenger_server::routes::{
        SESSION_COOKIE_NAME, extract_bearer_token, extract_cookie_token,
    };

    // Bearer: absent -> Ok(None)
    let empty = HeaderMap::new();
    assert_eq!(extract_bearer_token(&empty).unwrap(), None);

    // Bearer: valid -> Ok(Some)
    let mut valid_bearer = HeaderMap::new();
    valid_bearer.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok_valid_123"));
    assert_eq!(
        extract_bearer_token(&valid_bearer).unwrap(),
        Some("tok_valid_123".to_string())
    );

    // Bearer: duplicate headers -> Err
    let mut dup_bearer = HeaderMap::new();
    dup_bearer.append(AUTHORIZATION, HeaderValue::from_static("Bearer tok1"));
    dup_bearer.append(AUTHORIZATION, HeaderValue::from_static("Bearer tok2"));
    assert!(extract_bearer_token(&dup_bearer).is_err());

    // Bearer: non-UTF8, non-Bearer, empty, whitespace, overlong (>256B) -> Err
    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(AUTHORIZATION, HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap());
    assert!(extract_bearer_token(&non_utf8).is_err());

    for bad in [
        "Basic abc".to_string(),
        "Bearer".to_string(),
        "Bearer ".to_string(),
        "Bearer  tok".to_string(),
        "Bearer a b".to_string(),
        format!("Bearer {}", "x".repeat(257)),
    ] {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(&bad).unwrap());
        assert!(
            extract_bearer_token(&h).is_err(),
            "expected malformed bearer '{bad}' to fail closed"
        );
    }

    // Cookie: absent or unrelated cookies -> Ok(None)
    assert_eq!(extract_cookie_token(&empty).unwrap(), None);
    let mut headers = HeaderMap::new();
    headers.append(COOKIE, HeaderValue::from_static("theme=dark; lang=en"));
    assert_eq!(extract_cookie_token(&headers).unwrap(), None);

    // Cookie: single valid cookie -> Ok(Some)
    headers.append(
        COOKIE,
        HeaderValue::from_str(&format!("foo=bar; {SESSION_COOKIE_NAME}=tok_abc123; baz=1"))
            .unwrap(),
    );
    assert_eq!(
        extract_cookie_token(&headers).unwrap(),
        Some("tok_abc123".to_string())
    );

    // Cookie: empty/blank -> Err
    let mut blank = HeaderMap::new();
    blank.insert(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}=   ")).unwrap(),
    );
    assert!(extract_cookie_token(&blank).is_err());

    // Cookie: duplicate session cookies (including empty/malformed duplicates) -> Err
    for dup_cookie in [
        format!("{SESSION_COOKIE_NAME}=; {SESSION_COOKIE_NAME}=tok_valid"),
        format!("{SESSION_COOKIE_NAME}=tok_valid; {SESSION_COOKIE_NAME}="),
        format!("{SESSION_COOKIE_NAME}=tok1; {SESSION_COOKIE_NAME}=tok2"),
        format!("{SESSION_COOKIE_NAME}=tok_valid; {SESSION_COOKIE_NAME}"),
        format!("{SESSION_COOKIE_NAME}=a b"),
        format!("{SESSION_COOKIE_NAME}={}", "x".repeat(257)),
    ] {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_str(&dup_cookie).unwrap());
        assert!(
            extract_cookie_token(&h).is_err(),
            "expected malformed/duplicate cookie '{dup_cookie}' to fail closed"
        );
    }

    // Cookie: duplicates spread across multiple Cookie headers -> Err
    let mut multi_hdr = HeaderMap::new();
    multi_hdr.append(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}=tok1")).unwrap(),
    );
    multi_hdr.append(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}=tok2")).unwrap(),
    );
    assert!(extract_cookie_token(&multi_hdr).is_err());
}

#[test]
fn verify_cookie_csrf_enforces_headers_scheme_and_sfs_strictly() {
    use axum::http::header::{HOST, ORIGIN};
    use axum::http::{HeaderMap, HeaderValue, Method};
    use messenger_server::routes::verify_cookie_csrf;

    let https_only = vec!["https://app.example.com".to_string()];

    // Duplicate Origin, Host, or Sec-Fetch-Site must fail closed.
    let mut dup_origin = HeaderMap::new();
    dup_origin.append(ORIGIN, HeaderValue::from_static("https://app.example.com"));
    dup_origin.append(ORIGIN, HeaderValue::from_static("https://evil.example"));
    dup_origin.insert(HOST, HeaderValue::from_static("app.example.com"));
    assert!(verify_cookie_csrf(&Method::POST, &dup_origin, true, Some(&https_only)).is_err());

    let mut dup_host = HeaderMap::new();
    dup_host.insert(ORIGIN, HeaderValue::from_static("https://app.example.com"));
    dup_host.append(HOST, HeaderValue::from_static("app.example.com"));
    dup_host.append(HOST, HeaderValue::from_static("other.example.com"));
    assert!(verify_cookie_csrf(&Method::POST, &dup_host, true, Some(&https_only)).is_err());

    let mut dup_sfs = HeaderMap::new();
    dup_sfs.insert(ORIGIN, HeaderValue::from_static("https://app.example.com"));
    dup_sfs.insert(HOST, HeaderValue::from_static("app.example.com"));
    dup_sfs.append("sec-fetch-site", HeaderValue::from_static("same-origin"));
    dup_sfs.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(verify_cookie_csrf(&Method::POST, &dup_sfs, true, Some(&https_only)).is_err());

    // Reverse-proxy TLS (secure_cookies = true): http:// downgrade must be rejected even if Host matches.
    let mut downgrade = HeaderMap::new();
    downgrade.insert(ORIGIN, HeaderValue::from_static("http://app.example.com"));
    downgrade.insert(HOST, HeaderValue::from_static("app.example.com"));
    downgrade.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
    assert!(verify_cookie_csrf(&Method::POST, &downgrade, true, Some(&https_only)).is_err());

    // Sec-Fetch-Site: same-site is rejected on Host fallback when ALLOWED_ORIGINS is unset...
    let mut sfs_same_site_fallback = HeaderMap::new();
    sfs_same_site_fallback.insert(ORIGIN, HeaderValue::from_static("http://app.example.com"));
    sfs_same_site_fallback.insert(HOST, HeaderValue::from_static("app.example.com"));
    sfs_same_site_fallback.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
    assert!(verify_cookie_csrf(&Method::POST, &sfs_same_site_fallback, false, None).is_err());

    // ...but permitted when Origin is explicitly in ALLOWED_ORIGINS (cross-subdomain SPA).
    let mut sfs_same_site_allowed = HeaderMap::new();
    sfs_same_site_allowed.insert(ORIGIN, HeaderValue::from_static("https://app.example.com"));
    sfs_same_site_allowed.insert(HOST, HeaderValue::from_static("api.example.com"));
    sfs_same_site_allowed.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
    assert!(
        verify_cookie_csrf(&Method::POST, &sfs_same_site_allowed, true, Some(&https_only)).is_ok()
    );

    // Sec-Fetch-Site: cross-site is ALWAYS rejected, even if Origin is allowlisted.
    let mut sfs_cross = HeaderMap::new();
    sfs_cross.insert(ORIGIN, HeaderValue::from_static("https://app.example.com"));
    sfs_cross.insert(HOST, HeaderValue::from_static("app.example.com"));
    sfs_cross.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(verify_cookie_csrf(&Method::POST, &sfs_cross, true, Some(&https_only)).is_err());
}

#[test]
fn sanitize_user_agent_strips_zwj_variation_selectors_and_tags() {
    use messenger_server::models::sanitize_user_agent;

    // Invisible-only strings containing ZWJ, variation selectors, or Unicode tags return None.
    assert_eq!(sanitize_user_agent(Some("\u{200D}\u{FE0F}\u{E0001}\u{E0061}")), None);
    assert_eq!(sanitize_user_agent(Some("\u{FE00}\u{FE0F}\u{E0100}")), None);
    // Visible strings have those invisible chars stripped cleanly.
    assert_eq!(
        sanitize_user_agent(Some("Mozilla\u{200D}/5.0\u{FE0F}\u{E0020}Firefox")),
        Some("Mozilla/5.0Firefox".to_string())
    );
}

#[tokio::test]
async fn e2ee_custom_db_persistence_reopen_and_monotonic_epoch() {
    use messenger_server::models::{
        ConversationKeyEnvelope, UserDevice, UserIdentity, UserKeyBackup,
    };

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("e2ee_custom.db");

    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    let dev_id = Uuid::new_v4();
    let conv_id = Uuid::new_v4();
    let now = utc_now_micros();

    let identity = UserIdentity {
        user_id: alice_id,
        identity_pub: "BGVzdC1wdWJrZXktcGxhY2Vob2xkZXI=".into(),
        created_at: now,
        updated_at: now,
    };
    let device = UserDevice {
        device_id: dev_id,
        user_id: alice_id,
        label: "CLI Linux".into(),
        sign_pub: "c2lnbi1wdWI=".into(),
        dh_pub: "ZGgtcHVi".into(),
        root_signature: "cm9vdC1zaWc=".into(),
        created_at: now,
        revoked_at: None,
    };
    let mut members = vec![alice_id, bob_id];
    members.sort();
    let mut conv = Conversation {
        id: conv_id,
        kind: ConversationKind::Direct,
        direct_key: Some(direct_conversation_key(alice_id, bob_id)),
        name: None,
        creator_id: None,
        share_history_with_new_members: false,
        current_e2ee_epoch: 0,
        members,
        last_seq: 0,
        created_at: now,
    };
    let env = ConversationKeyEnvelope {
        conversation_id: conv_id,
        epoch: 1,
        target_device_id: dev_id,
        sender_device_id: dev_id,
        ephemeral_pub: "ZXBoLXB1Yg==".into(),
        wrapped_key: "d3JhcHBlZC1rZXk=".into(),
        signature: "c2lnbmF0dXJl".into(),
        created_at: now,
    };
    let backup = UserKeyBackup {
        user_id: alice_id,
        version: 1,
        nonce: "bm9uY2UxMjM0NTY=".into(),
        ciphertext: b"opaque-backup-ciphertext-bytes".to_vec(),
        updated_at: now,
    };

    {
        let store = CustomDbStore::open(&db_path).expect("open");
        store.put_conversation(conv.clone()).await.unwrap();
        store
            .put_user_identity(identity.clone(), Vec::new(), false)
            .await
            .unwrap();
        store.put_user_device(device.clone()).await.unwrap();

        conv.current_e2ee_epoch = 1;
        store
            .put_conversation_e2ee_epoch(conv.clone(), vec![env.clone()])
            .await
            .unwrap();

        // Stale put_conversation with epoch=0 must NEVER regress current_e2ee_epoch!
        let mut stale = conv.clone();
        stale.current_e2ee_epoch = 0;
        store.put_conversation(stale).await.unwrap();
        assert_eq!(
            store.get_conversation(conv_id).await.unwrap().unwrap().current_e2ee_epoch,
            1
        );

        store.put_user_key_backup(backup.clone()).await.unwrap();
        store.shutdown().await;
    }

    // Reopen from disk and verify every E2EE table & secondary index survived.
    {
        let store = CustomDbStore::open(&db_path).expect("reopen");
        assert_eq!(store.get_user_identity(alice_id).await.unwrap(), Some(identity));
        assert_eq!(store.get_user_device(dev_id).await.unwrap(), Some(device.clone()));
        assert_eq!(
            store.verify_e2ee_device_by_id_index(vec![dev_id]).await.unwrap(),
            vec![Some(alice_id)]
        );
        assert_eq!(
            store
                .list_conversation_e2ee_envelopes_for_device(conv_id, alice_id, dev_id, 0, 200)
                .await
                .unwrap(),
            vec![env]
        );
        assert_eq!(store.get_user_key_backup(alice_id).await.unwrap(), Some(backup));

        // Atomic identity reset revokes device and deletes backup in one WriteBatch.
        let mut revoked_dev = device.clone();
        revoked_dev.revoked_at = Some(now);
        let reset_id = UserIdentity {
            user_id: alice_id,
            identity_pub: "bmV3LWlkZW50aXR5".into(),
            created_at: now,
            updated_at: now,
        };
        store
            .put_user_identity(reset_id.clone(), vec![revoked_dev.clone()], true)
            .await
            .unwrap();
        assert_eq!(store.get_user_identity(alice_id).await.unwrap(), Some(reset_id));
        assert!(store.list_user_devices(alice_id, false).await.unwrap().is_empty());
        assert_eq!(
            store.list_user_devices(alice_id, true).await.unwrap(),
            vec![revoked_dev.clone()]
        );
        assert_eq!(store.get_user_key_backup(alice_id).await.unwrap(), None);

        // Stale unrevoked write must never clear revoked_at (PR33-L4).
        store.put_user_device(device).await.unwrap();
        assert_eq!(
            store.get_user_device(dev_id).await.unwrap(),
            Some(revoked_dev)
        );

        // purge_all_non_meta_keys preserves meta:* keys while clearing data keys (PR33-M5).
        store.set_backfill_state("in_progress").await.unwrap();
        let purged = store.purge_all_non_meta_keys().await.unwrap();
        assert!(purged > 0);
        assert_eq!(
            store.get_backfill_state().await.unwrap().as_deref(),
            Some("in_progress")
        );
        assert_eq!(store.get_user_identity(alice_id).await.unwrap(), None);
        store.shutdown().await;
    }
}
