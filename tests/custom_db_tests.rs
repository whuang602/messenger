use tempfile::tempdir;
use uuid::Uuid;

use messenger_server::hub::ConnectionHub;
use messenger_server::models::{
    Conversation, ConversationKind, Message, ServerWsMessage, Session, User,
    direct_conversation_key, normalize_username, utc_now_micros,
};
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

    let session = Session {
        token: Uuid::new_v4().to_string(),
        user_id: alice.id,
        created_at: utc_now_micros(),
    };

    let mut members = vec![alice.id, bob.id];
    members.sort();
    let conv = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Direct,
        direct_key: Some(direct_conversation_key(alice.id, bob.id)),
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

        assert_eq!(store.get_user_by_id(alice.id).await.unwrap(), Some(alice.clone()));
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
        assert_eq!(store.get_session(session.token.clone()).await.unwrap(), None);
        assert!(store.list_sessions().await.unwrap().is_empty());
    }

    // Re-open the exact same db-engine file from disk and verify everything persisted.
    let reopened = CustomDbStore::open(&db_path).expect("reopen custom db");
    assert_eq!(reopened.get_user_by_id(alice.id).await.unwrap(), Some(alice));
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
    assert_eq!(normalize_username("  Alice_01 ").unwrap(), "alice_01");
    assert!(normalize_username("a").is_err());
    assert!(normalize_username("bad name!").is_err());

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
