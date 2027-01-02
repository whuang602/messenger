use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use messenger_server::models::{
    AttachmentMeta, E2EE_MESSAGE_CONTENT_TYPE, MAX_ACTIVE_DEVICES_PER_USER, UserDevice,
    UserE2eeBundle, UserKeyBackupMeta, device_root_signature_message, envelope_signature_message,
    sha256_hex,
};
use messenger_server::routes::{
    E2eeBackupDeleteResponse, E2eeBackupResponse, E2eeBundlesResponse, E2eeDevicesResponse,
    E2eeIdentityResponse, EnvelopesBackfillResponse, EnvelopesListResponse, EpochRotationResponse,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};

use super::*;

fn signing_key(seed: u8) -> P256SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = seed.max(1);
    scalar[0] = seed.wrapping_mul(11).max(1);
    P256SigningKey::from_slice(&scalar).expect("valid P-256 scalar")
}

fn sample_pubkey(seed: u8) -> String {
    let sk = signing_key(seed);
    let point = sk.verifying_key().to_sec1_point(false);
    BASE64_STD.encode(point.as_bytes())
}

fn sample_sig(seed: u8) -> String {
    let sk = signing_key(seed);
    let sig: P256Signature = sk.sign(&[seed]);
    BASE64_STD.encode(sig.to_bytes())
}

fn sign_device_root(
    identity_seed: u8,
    user_id: Uuid,
    device_id: Uuid,
    sign_pub: &str,
    dh_pub: &str,
) -> String {
    let sk = signing_key(identity_seed);
    let msg = device_root_signature_message(user_id, device_id, sign_pub, dh_pub);
    let sig: P256Signature = sk.sign(msg.as_bytes());
    BASE64_STD.encode(sig.to_bytes())
}

fn sign_envelope(
    sender_seed: u8,
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
) -> String {
    let sk = signing_key(sender_seed);
    let msg = envelope_signature_message(
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        ephemeral_pub,
        wrapped_key,
    );
    let sig: P256Signature = sk.sign(msg.as_bytes());
    BASE64_STD.encode(sig.to_bytes())
}

fn signed_new_env(
    sender_seed: u8,
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: String,
    wrapped_key: String,
) -> serde_json::Value {
    let signature = sign_envelope(
        sender_seed,
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        &ephemeral_pub,
        &wrapped_key,
    );
    json!({
        "target_device_id": target_device_id,
        "ephemeral_pub": ephemeral_pub,
        "wrapped_key": wrapped_key,
        "signature": signature,
    })
}

#[allow(clippy::too_many_arguments)]
fn signed_hist_env(
    sender_seed: u8,
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: String,
    wrapped_key: String,
) -> serde_json::Value {
    let signature = sign_envelope(
        sender_seed,
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        &ephemeral_pub,
        &wrapped_key,
    );
    json!({
        "epoch": epoch,
        "target_device_id": target_device_id,
        "ephemeral_pub": ephemeral_pub,
        "wrapped_key": wrapped_key,
        "signature": signature,
    })
}

fn sample_wrapped_key(seed: u8) -> String {
    BASE64_STD.encode([seed; 60])
}

fn sample_nonce(seed: u8) -> String {
    BASE64_STD.encode([seed; 12])
}

async fn publish_identity(server: &TestServer, token: &str, seed: u8) -> E2eeIdentityResponse {
    let resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": sample_pubkey(seed) }))
        .send()
        .await
        .expect("put identity");
    assert_eq!(resp.status(), StatusCode::CREATED);
    resp.json().await.expect("identity response json")
}

async fn register_device(
    server: &TestServer,
    token: &str,
    user_id: Uuid,
    identity_seed: u8,
    label: &str,
    seed: u8,
) -> UserDevice {
    let device_id = Uuid::new_v4();
    let sign_pub = sample_pubkey(seed);
    let dh_pub = sample_pubkey(seed.wrapping_add(1));
    let root_signature = sign_device_root(identity_seed, user_id, device_id, &sign_pub, &dh_pub);
    let resp = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(token)
        .json(&json!({
            "device_id": device_id,
            "label": label,
            "sign_pub": sign_pub,
            "dh_pub": dh_pub,
            "root_signature": root_signature,
        }))
        .send()
        .await
        .expect("register device");
    assert_eq!(resp.status(), StatusCode::CREATED);
    resp.json().await.expect("user device json")
}

#[tokio::test]
async fn e2ee_identity_publish_idempotency_conflict_and_atomic_reset() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let token = alice.token.as_str();

    // 1. Reject invalid key encodings and unknown fields.
    let bad_resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": BASE64_STD.encode([0x02u8; 65]) }))
        .send()
        .await
        .unwrap();
    assert_error(bad_resp, StatusCode::BAD_REQUEST, "bad_request").await;

    let unknown_field = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": sample_pubkey(0x10), "extra": 123 }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_field.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Initial publish -> 201 Created.
    let first = publish_identity(&server, token, 0x10).await;
    assert_eq!(first.identity.user_id, alice.user.id);
    assert_eq!(first.identity.identity_pub, sample_pubkey(0x10));
    assert_eq!(first.revoked_devices_count, 0);
    assert!(!first.backup_cleared);

    // 3. Re-publishing the exact same key -> 200 OK (idempotent, timestamps unchanged).
    let idem_resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": sample_pubkey(0x10) }))
        .send()
        .await
        .unwrap();
    assert_eq!(idem_resp.status(), StatusCode::OK);
    let idem: E2eeIdentityResponse = idem_resp.json().await.unwrap();
    assert_eq!(idem.identity, first.identity);

    // 4. Register 2 devices + create a Recovery Key backup.
    let _dev1 = register_device(&server, token, alice.user.id, 0x10, "Desktop Web", 0x20).await;
    let _dev2 = register_device(&server, token, alice.user.id, 0x10, "iOS Safari", 0x30).await;
    let bak_resp = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 0,
            "nonce": sample_nonce(0x41),
            "ciphertext": BASE64_STD.encode(b"encrypted-recovery-backup-v1-bytes"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bak_resp.status(), StatusCode::CREATED);

    // 5. Replacing identity WITHOUT reset=true -> 409 Conflict; devices & backup intact.
    let conflict_resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": sample_pubkey(0x99) }))
        .send()
        .await
        .unwrap();
    assert_error(conflict_resp, StatusCode::CONFLICT, "conflict").await;

    let devs_before: E2eeDevicesResponse = server
        .client
        .get(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devs_before.devices.len(), 2);

    // 6. Replacing identity WITH reset=true requires current_password re-authentication.
    let reset_missing_pw = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({ "identity_pub": sample_pubkey(0x99), "reset": true }))
        .send()
        .await
        .unwrap();
    assert_error(reset_missing_pw, StatusCode::BAD_REQUEST, "bad_request").await;

    let reset_wrong_pw = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({
            "identity_pub": sample_pubkey(0x99),
            "reset": true,
            "current_password": "wrong-password-123",
        }))
        .send()
        .await
        .unwrap();
    assert_error(
        reset_wrong_pw,
        StatusCode::FORBIDDEN,
        "invalid_current_password",
    )
    .await;

    let reset_resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(token)
        .json(&json!({
            "identity_pub": sample_pubkey(0x99),
            "reset": true,
            "current_password": TEST_PASSWORD,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    let reset: E2eeIdentityResponse = reset_resp.json().await.unwrap();
    assert_eq!(reset.identity.identity_pub, sample_pubkey(0x99));
    assert_eq!(reset.identity.created_at, first.identity.created_at);
    assert!(reset.identity.updated_at >= first.identity.updated_at);
    assert_eq!(reset.revoked_devices_count, 2);
    assert!(reset.backup_cleared);

    // Active devices list is now empty; include_revoked=true shows both with revoked_at set.
    let active_after: E2eeDevicesResponse = server
        .client
        .get(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(active_after.devices.is_empty());

    let all_after: E2eeDevicesResponse = server
        .client
        .get(server.url("/api/v1/e2ee/devices?include_revoked=true"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all_after.devices.len(), 2);
    assert!(all_after.devices.iter().all(|d| d.revoked_at.is_some()));

    // Stale backup is gone.
    let bak_after = server
        .client
        .get(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_error(bak_after, StatusCode::NOT_FOUND, "not_found").await;

    // Audit parity across Postgres and db-engine.
    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.e2ee_identities_checked, 1);
    assert_eq!(audit.e2ee_devices_checked, 2);
    assert_eq!(audit.e2ee_backups_checked, 0);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_devices_bundles_revocation_idor_and_device_caps() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();

    // 1. Registering a device before publishing an identity fails cleanly.
    let pre_id_dev = Uuid::new_v4();
    let no_id = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": pre_id_dev,
            "label": "CLI",
            "sign_pub": sample_pubkey(0x11),
            "dh_pub": sample_pubkey(0x12),
            "root_signature": sample_sig(0x13),
        }))
        .send()
        .await
        .unwrap();
    assert_error(no_id, StatusCode::BAD_REQUEST, "bad_request").await;

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;

    // 2. Reject nil device_id and BiDi control characters in label.
    let nil_dev = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": Uuid::nil(),
            "label": "CLI",
            "sign_pub": sample_pubkey(0x11),
            "dh_pub": sample_pubkey(0x12),
            "root_signature": sample_sig(0x13),
        }))
        .send()
        .await
        .unwrap();
    assert_error(nil_dev, StatusCode::BAD_REQUEST, "bad_request").await;

    let bidi_dev_id = Uuid::new_v4();
    let bidi_label = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": bidi_dev_id,
            "label": "Safari\u{202E}spoof",
            "sign_pub": sample_pubkey(0x11),
            "dh_pub": sample_pubkey(0x12),
            "root_signature": sign_device_root(0x01, alice.user.id, bidi_dev_id, &sample_pubkey(0x11), &sample_pubkey(0x12)),
        }))
        .send()
        .await
        .unwrap();
    assert_error(bidi_label, StatusCode::BAD_REQUEST, "bad_request").await;

    // 3. Explicit client-chosen device_id works; duplicate device_id -> 409 Conflict.
    let explicit_id = Uuid::new_v4();
    let alice_sign_pub = sample_pubkey(0x11);
    let alice_dh_pub = sample_pubkey(0x12);
    let dev_resp = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": explicit_id,
            "label": "Linux CLI",
            "sign_pub": alice_sign_pub,
            "dh_pub": alice_dh_pub,
            "root_signature": sign_device_root(0x01, alice.user.id, explicit_id, &alice_sign_pub, &alice_dh_pub),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dev_resp.status(), StatusCode::CREATED);
    let alice_dev1: UserDevice = dev_resp.json().await.unwrap();
    assert_eq!(alice_dev1.device_id, explicit_id);

    let bob_dup_sign = sample_pubkey(0x14);
    let bob_dup_dh = sample_pubkey(0x15);
    let dup_dev = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(bob_tok)
        .json(&json!({
            "device_id": explicit_id,
            "label": "Hijack Attempt",
            "sign_pub": bob_dup_sign,
            "dh_pub": bob_dup_dh,
            "root_signature": sign_device_root(0x02, bob.user.id, explicit_id, &bob_dup_sign, &bob_dup_dh),
        }))
        .send()
        .await
        .unwrap();
    assert_error(dup_dev, StatusCode::CONFLICT, "conflict").await;

    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0x02, "Bob Phone", 0x21).await;

    // 4. Single & batch bundles (Carol has no E2EE yet -> identity: None, devices: []).
    let carol_bundle: UserE2eeBundle = server
        .client
        .get(server.url(&format!("/api/v1/e2ee/users/{}/bundle", carol.user.id)))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(carol_bundle.user_id, carol.user.id);
    assert!(carol_bundle.identity.is_none());
    assert!(carol_bundle.devices.is_empty());

    let unknown_bundle = server
        .client
        .get(server.url(&format!("/api/v1/e2ee/users/{}/bundle", Uuid::new_v4())))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_error(unknown_bundle, StatusCode::NOT_FOUND, "not_found").await;

    let batch: E2eeBundlesResponse = server
        .client
        .post(server.url("/api/v1/e2ee/bundles"))
        .bearer_auth(alice_tok)
        .json(&json!({ "user_ids": [alice.user.id, bob.user.id, carol.user.id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch.bundles.len(), 3);
    let bob_entry = batch
        .bundles
        .iter()
        .find(|b| b.user_id == bob.user.id)
        .unwrap();
    assert_eq!(bob_entry.devices.len(), 1);
    assert_eq!(bob_entry.devices[0].device_id, bob_dev.device_id);

    // 5. IDOR: Bob cannot revoke Alice's device -> 404 Not Found.
    let idor = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev1.device_id)))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap();
    assert_error(idor, StatusCode::NOT_FOUND, "not_found").await;

    // 6. Alice revokes her device; second DELETE is idempotent and preserves revoked_at.
    let revoked1: UserDevice = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev1.device_id)))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoked1.revoked_at.is_some());

    let revoked2: UserDevice = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev1.device_id)))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revoked1.revoked_at, revoked2.revoked_at);

    // Revoked device disappears from public bundle.
    let alice_bundle: UserE2eeBundle = server
        .client
        .get(server.url(&format!("/api/v1/e2ee/users/{}/bundle", alice.user.id)))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_bundle.devices.is_empty());

    // 7. Active device cap enforcement: register MAX_ACTIVE_DEVICES_PER_USER devices,
    //    33rd fails with 400, revoking one unblocks registering another.
    let mut created_ids = Vec::new();
    for i in 0..MAX_ACTIVE_DEVICES_PER_USER {
        let dev = register_device(
            &server,
            alice_tok,
            alice.user.id,
            0x01,
            &format!("Device {i}"),
            (i as u8).wrapping_add(0x40),
        )
        .await;
        created_ids.push(dev.device_id);
    }
    let over_cap_id = Uuid::new_v4();
    let over_cap_sign = sample_pubkey(0xEE);
    let over_cap_dh = sample_pubkey(0xEF);
    let over_cap = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": over_cap_id,
            "label": "Over Cap",
            "sign_pub": over_cap_sign,
            "dh_pub": over_cap_dh,
            "root_signature": sign_device_root(0x01, alice.user.id, over_cap_id, &over_cap_sign, &over_cap_dh),
        }))
        .send()
        .await
        .unwrap();
    assert_error(over_cap, StatusCode::BAD_REQUEST, "bad_request").await;

    let revoke_one = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", created_ids[0])))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_one.status(), StatusCode::OK);
    let _replacement =
        register_device(&server, alice_tok, alice.user.id, 0x01, "Replacement", 0xF1).await;

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_epoch_rotation_cas_race_ws_fanout_and_envelope_isolation() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let eve = server.register("eve").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();
    let eve_tok = eve.token.as_str();

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;
    publish_identity(&server, eve_tok, 0x03).await;
    let alice_dev = register_device(&server, alice_tok, alice.user.id, 0x01, "Alice Web", 0x10).await;
    let alice_revoked =
        register_device(&server, alice_tok, alice.user.id, 0x01, "Alice Old", 0x15).await;
    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0x02, "Bob CLI", 0x20).await;
    let eve_dev = register_device(&server, eve_tok, eve.user.id, 0x03, "Eve Box", 0x30).await;

    let revoke_res = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_revoked.device_id)))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_res.status(), StatusCode::OK);

    let conv = server.direct_conversation(alice_tok, "bob").await;
    assert_eq!(conv.current_e2ee_epoch, 0);

    // Connect live WebSockets for Alice, Bob, and outsider Eve.
    let mut alice_ws = server.connect_ws(alice_tok).await;
    let mut bob_ws = server.connect_ws(bob_tok).await;
    let mut eve_ws = server.connect_ws(eve_tok).await;

    // 1. Negative security checks before rotation:
    // Non-member Eve cannot rotate.
    let eve_rot = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(eve_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": eve_dev.device_id,
            "envelopes": [{
                "target_device_id": alice_dev.device_id,
                "ephemeral_pub": sample_pubkey(0x50),
                "wrapped_key": sample_wrapped_key(0x51),
                "signature": sample_sig(0x52),
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_error(eve_rot, StatusCode::FORBIDDEN, "forbidden").await;

    // Spoofing Bob's sender_device_id or using Alice's revoked device fails -> 403.
    for bad_sender in [bob_dev.device_id, alice_revoked.device_id] {
        let resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
            .bearer_auth(alice_tok)
            .json(&json!({
                "expected_current_epoch": 0,
                "sender_device_id": bad_sender,
                "envelopes": [{
                    "target_device_id": alice_dev.device_id,
                    "ephemeral_pub": sample_pubkey(0x50),
                    "wrapped_key": sample_wrapped_key(0x51),
                    "signature": sample_sig(0x52),
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_error(resp, StatusCode::FORBIDDEN, "forbidden").await;
    }

    // Wrapping for a revoked device or non-member device fails -> 400.
    for bad_target in [alice_revoked.device_id, eve_dev.device_id] {
        let resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
            .bearer_auth(alice_tok)
            .json(&json!({
                "expected_current_epoch": 0,
                "sender_device_id": alice_dev.device_id,
                "envelopes": [{
                    "target_device_id": bad_target,
                    "ephemeral_pub": sample_pubkey(0x50),
                    "wrapped_key": sample_wrapped_key(0x51),
                    "signature": sample_sig(0x52),
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // 2. Valid rotation 0 -> 1 succeeds and broadcasts EpochRotated to Alice & Bob only.
    let rot1_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x60), sample_wrapped_key(0x61)),
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x63), sample_wrapped_key(0x64)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot1_resp.status(), StatusCode::CREATED);
    let rot1: EpochRotationResponse = rot1_resp.json().await.unwrap();
    assert_eq!(rot1.epoch, 1);
    assert_eq!(rot1.envelopes_created, 2);

    for (who, ws) in [("alice", &mut alice_ws), ("bob", &mut bob_ws)] {
        match next_ws_frame(ws).await {
            ServerWsMessage::EpochRotated {
                conversation_id,
                epoch,
                sender_device_id,
            } => {
                assert_eq!(conversation_id, conv.id, "{who}");
                assert_eq!(epoch, 1, "{who}");
                assert_eq!(sender_device_id, alice_dev.device_id, "{who}");
            }
            other => panic!("{who}: expected EpochRotated, got {other:?}"),
        }
    }
    assert_no_ws_frame(&mut eve_ws, "outsider eve").await;

    // 3. Concurrent CAS race: 8 parallel rotations all expecting epoch 1 -> exact 1 wins (201), 7 fail (409).
    let race_futs = (0..8).map(|i| {
        let client = server.client.clone();
        let url = server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id));
        let token = if i % 2 == 0 {
            alice_tok.to_string()
        } else {
            bob_tok.to_string()
        };
        let sender_dev = if i % 2 == 0 {
            alice_dev.device_id
        } else {
            bob_dev.device_id
        };
        let sender_seed = if i % 2 == 0 { 0x10u8 } else { 0x20u8 };
        let a_dev = alice_dev.device_id;
        let b_dev = bob_dev.device_id;
        let cid = conv.id;
        async move {
            client
                .post(url)
                .bearer_auth(token)
                .json(&json!({
                    "expected_current_epoch": 1,
                    "sender_device_id": sender_dev,
                    "envelopes": [
                        signed_new_env(sender_seed, cid, 2, sender_dev, a_dev, sample_pubkey(0x70 + i as u8), sample_wrapped_key(0x78 + i as u8)),
                        signed_new_env(sender_seed, cid, 2, sender_dev, b_dev, sample_pubkey(0x90 + i as u8), sample_wrapped_key(0x98 + i as u8)),
                    ]
                }))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let statuses = join_all(race_futs).await;
    let wins = statuses.iter().filter(|&&s| s == StatusCode::CREATED).count();
    let conflicts = statuses
        .iter()
        .filter(|&&s| s == StatusCode::CONFLICT)
        .count();
    assert_eq!(wins, 1, "expected exact 1 winner in CAS race: {statuses:?}");
    assert_eq!(
        conflicts, 7,
        "expected exact 7 conflicts in CAS race: {statuses:?}"
    );

    // 4. IDOR check: Alice cannot fetch envelopes addressed to Bob's device -> 403 Forbidden.
    let idor_env = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            conv.id, bob_dev.device_id
        )))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_error(idor_env, StatusCode::FORBIDDEN, "forbidden").await;

    // Outsider Eve cannot fetch envelopes even for Eve's own device -> 403 Forbidden.
    let eve_env = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            conv.id, eve_dev.device_id
        )))
        .bearer_auth(eve_tok)
        .send()
        .await
        .unwrap();
    assert_error(eve_env, StatusCode::FORBIDDEN, "forbidden").await;

    // 5. Bob fetches all envelopes (epochs 1 & 2), paginated (limit=1 -> has_more=true),
    //    then incremental after_epoch=1&limit=1 -> has_more=false.
    let bob_all: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            conv.id, bob_dev.device_id
        )))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_all.envelopes.len(), 2);
    assert!(!bob_all.has_more);
    assert_eq!(bob_all.envelopes[0].epoch, 1);
    assert_eq!(bob_all.envelopes[1].epoch, 2);

    let bob_page1: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}&limit=1",
            conv.id, bob_dev.device_id
        )))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_page1.envelopes.len(), 1);
    assert_eq!(bob_page1.envelopes[0].epoch, 1);
    assert!(bob_page1.has_more);

    let bob_inc: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}&after_epoch=1&limit=1",
            conv.id, bob_dev.device_id
        )))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_inc.envelopes.len(), 1);
    assert_eq!(bob_inc.envelopes[0].epoch, 2);
    assert!(!bob_inc.has_more);

    // Invalid limit bounds (0 and 501) are rejected with 400.
    for bad_limit in [0usize, 501] {
        let resp = server
            .client
            .get(server.url(&format!(
                "/api/v1/conversations/{}/e2ee/envelopes?device_id={}&limit={bad_limit}",
                conv.id, bob_dev.device_id
            )))
            .bearer_auth(bob_tok)
            .send()
            .await
            .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // Revoked device can no longer pull envelopes even with a live session (MEDIUM-2).
    let revoke_bob = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", bob_dev.device_id)))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_bob.status(), StatusCode::OK);
    let revoked_env = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            conv.id, bob_dev.device_id
        )))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap();
    assert_error(revoked_env, StatusCode::FORBIDDEN, "forbidden").await;

    // Non-member calling POST .../e2ee/envelopes on a plaintext (epoch=0) conversation
    // must get 403 Forbidden, never 400 Bad Request (LOW-1).
    let plain_conv = server.direct_conversation(alice_tok, "eve").await;
    let probe_plain = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            plain_conv.id
        )))
        .bearer_auth(bob_tok)
        .json(&json!({
            "sender_device_id": bob_dev.device_id,
            "envelopes": [{
                "epoch": 1,
                "target_device_id": alice_dev.device_id,
                "ephemeral_pub": sample_pubkey(0xA1),
                "wrapped_key": sample_wrapped_key(0xA2),
                "signature": sample_sig(0xA3),
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_error(probe_plain, StatusCode::FORBIDDEN, "forbidden").await;

    // Conversation summary reflects current_e2ee_epoch == 2.
    let convs: ConversationsListResponse = server
        .client
        .get(server.url("/api/v1/conversations"))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_conv = convs
        .conversations
        .iter()
        .find(|c| c.id == conv.id)
        .unwrap();
    assert_eq!(bob_conv.current_e2ee_epoch, 2);

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(audit.e2ee_envelopes_checked, 4);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_historical_envelopes_respect_group_history_visibility() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;
    let dave = server.register("dave").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();
    let carol_tok = carol.token.as_str();
    let dave_tok = dave.token.as_str();

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;
    publish_identity(&server, carol_tok, 0x03).await;
    publish_identity(&server, dave_tok, 0x04).await;
    let alice_dev = register_device(&server, alice_tok, alice.user.id, 0x01, "Alice", 0x11).await;
    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0x02, "Bob", 0x21).await;
    let carol_dev1 =
        register_device(&server, carol_tok, carol.user.id, 0x03, "Carol 1", 0x31).await;
    let dave_dev = register_device(&server, dave_tok, dave.user.id, 0x04, "Dave", 0x41).await;

    // 1. Group with share_history_with_new_members = false.
    let private_group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "name": "Private E2EE",
            "member_ids": [bob.user.id],
            "share_history_with_new_members": false,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Establish epoch 1, then send a pre-join E2EE message (so last_seq = 1).
    let rot1 = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/epochs",
            private_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, private_group.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x50), sample_wrapped_key(0x51)),
                signed_new_env(0x11, private_group.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x53), sample_wrapped_key(0x54)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot1.status(), StatusCode::CREATED);
    server
        .send_message(
            alice_tok,
            json!({
                "conversation_id": private_group.id,
                "content_type": E2EE_MESSAGE_CONTENT_TYPE,
                "body": "{\"v\":1,\"epoch\":1,\"ct\":\"prejoin\"}",
            }),
        )
        .await;

    // Add Carol -> visible_from_seq = 1, min_e2ee_epoch = 2 (cannot receive pre-join epoch 1!).
    let add_carol = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", private_group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({ "user_id": carol.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_carol.status(), StatusCode::OK);

    // Regression (HIGH-1): BEFORE rotating to epoch 2, `current_e2ee_epoch` is still 1
    // (a pre-join epoch!). Backfilling epoch 1 for Carol MUST be forbidden (403).
    let pre_rot_backfill = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            private_group.id
        )))
        .bearer_auth(bob_tok)
        .json(&json!({
            "sender_device_id": bob_dev.device_id,
            "envelopes": [
                signed_hist_env(0x21, private_group.id, 1, bob_dev.device_id, carol_dev1.device_id, sample_pubkey(0x5E), sample_wrapped_key(0x5F)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(pre_rot_backfill, StatusCode::FORBIDDEN, "forbidden").await;

    // Rotating to epoch 2 WITH historical epoch 1 for Carol is forbidden -> 403.
    let bad_hist_rot = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/epochs",
            private_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 1,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x5A), sample_wrapped_key(0x5B)),
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x5D), sample_wrapped_key(0x5E)),
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x60), sample_wrapped_key(0x61)),
            ],
            "historical_envelopes": [
                signed_hist_env(0x11, private_group.id, 1, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x63), sample_wrapped_key(0x64)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(bad_hist_rot, StatusCode::FORBIDDEN, "forbidden").await;

    // Rotating to epoch 2 cleanly (no pre-join historical envelope for Carol) succeeds.
    let good_rot2 = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/epochs",
            private_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 1,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x66), sample_wrapped_key(0x67)),
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x69), sample_wrapped_key(0x6A)),
                signed_new_env(0x11, private_group.id, 2, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x6C), sample_wrapped_key(0x6D)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(good_rot2.status(), StatusCode::CREATED);

    // Direct backfill of historical epoch 1 for Carol is also forbidden -> 403.
    let bad_backfill = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            private_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_hist_env(0x11, private_group.id, 1, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x70), sample_wrapped_key(0x71)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(bad_backfill, StatusCode::FORBIDDEN, "forbidden").await;

    // Backfilling CURRENT epoch (2) for Carol's newly linked second device succeeds & is idempotent.
    let carol_dev2 =
        register_device(&server, carol_tok, carol.user.id, 0x03, "Carol 2", 0x35).await;
    let backfill_curr: EnvelopesBackfillResponse = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            private_group.id
        )))
        .bearer_auth(carol_tok)
        .json(&json!({
            "sender_device_id": carol_dev1.device_id,
            "envelopes": [
                signed_hist_env(0x31, private_group.id, 2, carol_dev1.device_id, carol_dev2.device_id, sample_pubkey(0x73), sample_wrapped_key(0x74)),
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(backfill_curr.envelopes_created, 1);

    let backfill_dup: EnvelopesBackfillResponse = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            private_group.id
        )))
        .bearer_auth(carol_tok)
        .json(&json!({
            "sender_device_id": carol_dev1.device_id,
            "envelopes": [
                signed_hist_env(0x31, private_group.id, 2, carol_dev1.device_id, carol_dev2.device_id, sample_pubkey(0x76), sample_wrapped_key(0x77)),
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(backfill_dup.envelopes_created, 0);

    // 2. Group with share_history_with_new_members = true ALLOWS historical epoch 1 backfill for Dave.
    let shared_group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "name": "Shared History E2EE",
            "member_ids": [bob.user.id],
            "share_history_with_new_members": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let shared_rot1 = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/epochs",
            shared_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, shared_group.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x80), sample_wrapped_key(0x81)),
                signed_new_env(0x11, shared_group.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x83), sample_wrapped_key(0x84)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(shared_rot1.status(), StatusCode::CREATED);
    server
        .send_message(
            alice_tok,
            json!({
                "conversation_id": shared_group.id,
                "content_type": E2EE_MESSAGE_CONTENT_TYPE,
                "body": "{\"v\":1,\"epoch\":1,\"ct\":\"shared\"}",
            }),
        )
        .await;

    let add_dave = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", shared_group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({ "user_id": dave.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_dave.status(), StatusCode::OK);

    // Anti-squatting: non-owner Bob races ahead and squats Dave's epoch-1 slot with garbage;
    // group owner Alice MUST still supersede Bob's third-party slot on backfill!
    let bob_squat = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes",
            shared_group.id
        )))
        .bearer_auth(bob_tok)
        .json(&json!({
            "sender_device_id": bob_dev.device_id,
            "envelopes": [
                signed_hist_env(0x21, shared_group.id, 1, bob_dev.device_id, dave_dev.device_id, sample_pubkey(0x99), sample_wrapped_key(0x99)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_squat.status(), StatusCode::OK);

    let shared_rot2: EpochRotationResponse = server
        .client
        .post(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/epochs",
            shared_group.id
        )))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 1,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, shared_group.id, 2, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x80), sample_wrapped_key(0x81)),
                signed_new_env(0x11, shared_group.id, 2, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x89), sample_wrapped_key(0x8A)),
                signed_new_env(0x11, shared_group.id, 2, alice_dev.device_id, dave_dev.device_id, sample_pubkey(0x83), sample_wrapped_key(0x84)),
            ],
            "historical_envelopes": [
                signed_hist_env(0x11, shared_group.id, 1, alice_dev.device_id, dave_dev.device_id, sample_pubkey(0x86), sample_wrapped_key(0x87)),
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(shared_rot2.epoch, 2);
    assert_eq!(shared_rot2.envelopes_created, 4);

    let dave_envs: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            shared_group.id, dave_dev.device_id
        )))
        .bearer_auth(dave_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dave_ep1 = dave_envs
        .envelopes
        .iter()
        .find(|e| e.epoch == 1)
        .expect("dave should have epoch 1 envelope");
    assert_eq!(dave_ep1.sender_device_id, alice_dev.device_id);
    assert_eq!(dave_ep1.wrapped_key, sample_wrapped_key(0x87));
    assert_eq!(dave_envs.envelopes.len(), 2);
    assert_eq!(dave_envs.envelopes[0].epoch, 1);
    assert_eq!(dave_envs.envelopes[1].epoch, 2);

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_recovery_key_backup_optimistic_locking_and_limits() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let token = alice.token.as_str();

    // 1. Missing backup returns 404; creating with expected_version=1 returns 409.
    let missing = server
        .client
        .get(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_error(missing, StatusCode::NOT_FOUND, "not_found").await;

    let wrong_init = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 1,
            "nonce": sample_nonce(0x01),
            "ciphertext": BASE64_STD.encode([0xAAu8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_error(wrong_init, StatusCode::CONFLICT, "conflict").await;

    // 2. Reject invalid ciphertext (< 16 bytes) and invalid nonce (11 bytes).
    let short_ct = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 0,
            "nonce": sample_nonce(0x01),
            "ciphertext": BASE64_STD.encode([0xAAu8; 15]),
        }))
        .send()
        .await
        .unwrap();
    assert_error(short_ct, StatusCode::BAD_REQUEST, "bad_request").await;

    let bad_nonce = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 0,
            "nonce": BASE64_STD.encode([0x01u8; 11]),
            "ciphertext": BASE64_STD.encode([0xAAu8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_error(bad_nonce, StatusCode::BAD_REQUEST, "bad_request").await;

    // 3. Create backup v1.
    let v1_bytes = b"encrypted-recovery-backup-payload-v1".to_vec();
    let create_resp = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 0,
            "nonce": sample_nonce(0x11),
            "ciphertext": BASE64_STD.encode(&v1_bytes),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let meta1: UserKeyBackupMeta = create_resp.json().await.unwrap();
    assert_eq!(meta1.version, 1);
    assert_eq!(meta1.byte_size, v1_bytes.len() as i64);
    assert_eq!(meta1.sha256, sha256_hex(&v1_bytes));

    let fetched: E2eeBackupResponse = server
        .client
        .get(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched.version, 1);
    assert_eq!(fetched.ciphertext, BASE64_STD.encode(&v1_bytes));
    assert_eq!(fetched.sha256, meta1.sha256);

    // 4. Concurrent optimistic-locking race: 6 parallel updates expecting version 1 -> 1 wins, 5 get 409.
    let race = (0..6).map(|i| {
        let client = server.client.clone();
        let url = server.url("/api/v1/e2ee/backup");
        let tok = token.to_string();
        async move {
            let ct = format!("encrypted-recovery-backup-v2-racer-{i}-padding");
            client
                .put(url)
                .bearer_auth(tok)
                .json(&json!({
                    "expected_version": 1,
                    "nonce": sample_nonce(0x20 + i as u8),
                    "ciphertext": BASE64_STD.encode(ct.as_bytes()),
                }))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let statuses = join_all(race).await;
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "statuses: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::CONFLICT)
            .count(),
        5,
        "statuses: {statuses:?}"
    );

    let after_race: E2eeBackupResponse = server
        .client
        .get(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_race.version, 2);

    // Verify audit parity while backup is populated.
    let audit1 = server.audit().await;
    assert!(audit1.in_sync, "audit discrepancies: {:?}", audit1.discrepancies);
    assert_eq!(audit1.e2ee_backups_checked, 1);

    // 5. Delete backup requires current_password re-authentication (and is idempotent).
    let del_wrong_pw = server
        .client
        .delete(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({ "current_password": "wrong-password-123" }))
        .send()
        .await
        .unwrap();
    assert_error(
        del_wrong_pw,
        StatusCode::FORBIDDEN,
        "invalid_current_password",
    )
    .await;

    let del1: E2eeBackupDeleteResponse = server
        .client
        .delete(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({ "current_password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del1.deleted);

    let del2: E2eeBackupDeleteResponse = server
        .client
        .delete(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({ "current_password": TEST_PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!del2.deleted);

    let audit2 = server.audit().await;
    assert!(audit2.in_sync, "audit discrepancies: {:?}", audit2.discrepancies);
    assert_eq!(audit2.e2ee_backups_checked, 0);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_encrypted_blobs_and_32kib_e2ee_messages_over_http_and_ws() {
    let server = TestServer::start_with_state(Some(ADMIN_TOKEN), |state| {
        // Small quota (128 KiB) to verify 507 enforcement on /blobs too.
        state.with_max_total_attachment_bytes(128 * 1024)
    })
    .await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let eve = server.register("eve").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();
    let eve_tok = eve.token.as_str();

    let conv = server.direct_conversation(alice_tok, "bob").await;

    // 1. Opaque encrypted ciphertext (non-raster bytes) succeeds on /blobs and strips X-Filename.
    let blob_bytes: Vec<u8> = (0..4096u32).map(|i| ((i * 73 + 19) % 251) as u8).collect();
    let blob_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/blobs", conv.id)))
        .bearer_auth(alice_tok)
        .header("x-filename", "top-secret-passport.png")
        .header("content-type", "application/octet-stream")
        .body(blob_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(blob_resp.status(), StatusCode::CREATED);
    let meta: AttachmentMeta = blob_resp.json().await.unwrap();
    assert_eq!(meta.content_type, "application/octet-stream");
    assert_eq!(meta.filename, "encrypted.bin");
    assert_eq!(meta.byte_size, blob_bytes.len() as i64);
    assert_eq!(meta.sha256, sha256_hex(&blob_bytes));

    // Reject too-short (< 16B) blob, non-member upload, and quota breach (507).
    let tiny = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/blobs", conv.id)))
        .bearer_auth(alice_tok)
        .body(vec![0xAAu8; 15])
        .send()
        .await
        .unwrap();
    assert_error(tiny, StatusCode::BAD_REQUEST, "bad_request").await;

    let non_member = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/blobs", conv.id)))
        .bearer_auth(eve_tok)
        .body(vec![0xBBu8; 64])
        .send()
        .await
        .unwrap();
    assert_error(non_member, StatusCode::FORBIDDEN, "forbidden").await;

    let over_quota = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/blobs", conv.id)))
        .bearer_auth(alice_tok)
        .body(vec![0xCCu8; 128 * 1024])
        .send()
        .await
        .unwrap();
    assert_error(
        over_quota,
        StatusCode::INSUFFICIENT_STORAGE,
        "insufficient_storage",
    )
    .await;

    // Plaintext 16 KiB + 1 is rejected (before E2EE epoch is enabled), and E2EE on epoch 0 is rejected.
    let too_big_plain = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "conversation_id": conv.id,
            "content_type": "text/plain",
            "body": "x".repeat(16 * 1024 + 1),
        }))
        .send()
        .await
        .unwrap();
    assert_error(too_big_plain, StatusCode::BAD_REQUEST, "bad_request").await;

    let e2ee_before_epoch = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "conversation_id": conv.id,
            "content_type": E2EE_MESSAGE_CONTENT_TYPE,
            "body": "{\"v\":1,\"epoch\":1,\"ct\":\"too_early\"}",
        }))
        .send()
        .await
        .unwrap();
    assert_error(e2ee_before_epoch, StatusCode::BAD_REQUEST, "bad_request").await;

    // Establish epoch 1 on conv before sending application/x-e2ee-v1 messages.
    publish_identity(&server, alice_tok, 0xA1).await;
    publish_identity(&server, bob_tok, 0xA2).await;
    let alice_dev = register_device(&server, alice_tok, alice.user.id, 0xA1, "Alice", 0xA3).await;
    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0xA2, "Bob", 0xA4).await;
    let ep1 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0xA3, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0xA5), sample_wrapped_key(0xA5)),
                signed_new_env(0xA3, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0xA6), sample_wrapped_key(0xA6)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ep1.status(), StatusCode::CREATED);

    // 2. Link blob in a 24 KiB application/x-e2ee-v1 message (above 16 KiB plaintext cap).
    let e2ee_24k = format!(
        "{{\"v\":1,\"epoch\":1,\"ct\":\"{}\"}}",
        "A".repeat(24 * 1024)
    );
    let msg = server
        .send_message(
            alice_tok,
            json!({
                "conversation_id": conv.id,
                "content_type": E2EE_MESSAGE_CONTENT_TYPE,
                "body": e2ee_24k,
                "attachment_id": meta.id,
            }),
        )
        .await;
    assert_eq!(msg.content_type, E2EE_MESSAGE_CONTENT_TYPE);
    assert_eq!(msg.attachment.as_ref().map(|a| a.id), Some(meta.id));

    // E2EE 32 KiB + 1 is STILL rejected.
    let too_big_e2ee = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "conversation_id": conv.id,
            "content_type": E2EE_MESSAGE_CONTENT_TYPE,
            "body": "x".repeat(32 * 1024 + 1),
        }))
        .send()
        .await
        .unwrap();
    assert_error(too_big_e2ee, StatusCode::BAD_REQUEST, "bad_request").await;

    // 3. Download encrypted blob as Bob: verify exact bytes + Content-Disposition: attachment + sandbox headers.
    let dl = server
        .client
        .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers().get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        dl.headers().get("content-disposition").unwrap(),
        "attachment; filename=\"encrypted.bin\""
    );
    assert_eq!(
        dl.headers().get("content-security-policy").unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(dl.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(
        dl.headers().get("cache-control").unwrap(),
        "private, no-store"
    );
    assert_eq!(
        dl.headers().get("x-content-sha256").unwrap().to_str().unwrap(),
        meta.sha256
    );
    assert_eq!(dl.bytes().await.unwrap().as_ref(), blob_bytes.as_slice());

    // 4. Send a 28 KiB application/x-e2ee-v1 message over WebSocket (fits in bumped 48 KiB WS frame cap).
    let mut alice_ws = server.connect_ws(alice_tok).await;
    let mut bob_ws = server.connect_ws(bob_tok).await;
    // Drain Bob's offline catch-up message from step 2.
    let _ = next_ws_frame(&mut bob_ws).await;
    // Drain Alice's Delivered frame from Bob's catch-up.
    let _ = drain_ws_frames(&mut alice_ws, Duration::from_millis(150)).await;

    let e2ee_28k = format!(
        "{{\"v\":1,\"epoch\":1,\"ct\":\"{}\"}}",
        "B".repeat(28 * 1024)
    );
    ws_send(
        &mut alice_ws,
        json!({
            "type": "send_message",
            "client_msg_id": "ws-e2ee-28k",
            "conversation_id": conv.id,
            "content_type": E2EE_MESSAGE_CONTENT_TYPE,
            "body": e2ee_28k,
        }),
    )
    .await;

    let mut got_ack = false;
    for _ in 0..3 {
        match next_ws_frame(&mut alice_ws).await {
            ServerWsMessage::MessageAck {
                client_msg_id,
                message,
            } => {
                assert_eq!(client_msg_id.as_deref(), Some("ws-e2ee-28k"));
                assert_eq!(message.content_type, E2EE_MESSAGE_CONTENT_TYPE);
                assert_eq!(message.body.len(), e2ee_28k.len());
                got_ack = true;
                break;
            }
            ServerWsMessage::Delivered { .. } => continue,
            other => panic!("unexpected frame on alice_ws: {other:?}"),
        }
    }
    assert!(got_ack);

    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => {
            assert_eq!(message.content_type, E2EE_MESSAGE_CONTENT_TYPE);
            assert_eq!(message.body, e2ee_28k);
        }
        other => panic!("expected live 28 KiB E2EE message on bob_ws, got {other:?}"),
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_startup_backfill_drift_detection_and_redaction() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;
    let alice_dev =
        register_device(&server, alice_tok, alice.user.id, 0x01, "Alice Primary", 0x10).await;
    let bob_dev =
        register_device(&server, bob_tok, bob.user.id, 0x02, "Bob Primary", 0x20).await;

    let conv = server.direct_conversation(alice_tok, "bob").await;

    let secret_wrapped = sample_wrapped_key(0x5A);
    let rot = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x51), secret_wrapped.clone()),
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x53), sample_wrapped_key(0x5B)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot.status(), StatusCode::CREATED);

    let secret_backup_plain = b"SUPER_SECRET_BACKUP_CIPHERTEXT_MARKER_999";
    let secret_backup_b64 = BASE64_STD.encode(secret_backup_plain);
    let bak = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_version": 0,
            "nonce": sample_nonce(0x61),
            "ciphertext": secret_backup_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bak.status(), StatusCode::CREATED);

    // 1. Rebuild a brand-new empty db-engine file via startup backfill and verify 100% parity!
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_db_path = fresh_dir.path().join("backfilled.db");
    let fresh_store = open_store(&server.db_url, &fresh_db_path).await;
    let summary = fresh_store
        .backfill_custom_db_if_empty()
        .await
        .expect("backfill into fresh db-engine");
    assert!(!summary.skipped);
    assert_eq!(summary.e2ee_identities, 2);
    assert_eq!(summary.e2ee_devices, 2);
    assert_eq!(summary.e2ee_envelopes, 2);
    assert_eq!(summary.e2ee_backups, 1);

    let fresh_audit = fresh_store.run_full_audit().await.unwrap();
    assert!(
        fresh_audit.in_sync,
        "backfilled audit discrepancies: {:?}",
        fresh_audit.discrepancies
    );
    assert_eq!(fresh_audit.e2ee_identities_checked, 2);
    assert_eq!(fresh_audit.e2ee_devices_checked, 2);
    assert_eq!(fresh_audit.e2ee_envelopes_checked, 2);
    assert_eq!(fresh_audit.e2ee_backups_checked, 1);

    // 2. Inject synthetic drift into the fresh custom_db:
    //    - delete envelope key
    //    - delete backup raw ciphertext key (leaving meta)
    //    - delete e2ee_dev_by_id secondary index key
    fresh_store
        .custom_db()
        .debug_delete_raw_key(format!(
            "e2ee_env:{}:{}:{:020}",
            conv.id, alice_dev.device_id, 1
        ))
        .await
        .unwrap();
    fresh_store
        .custom_db()
        .debug_delete_raw_key(format!("e2ee_bak_data:{}", alice.user.id))
        .await
        .unwrap();
    fresh_store
        .custom_db()
        .debug_delete_raw_key(format!("e2ee_dev_by_id:{}", bob_dev.device_id))
        .await
        .unwrap();

    let drift_audit = fresh_store.run_full_audit().await.unwrap();
    assert!(!drift_audit.in_sync);
    let types: BTreeSet<&str> = drift_audit
        .discrepancies
        .iter()
        .map(|d| d.entity_type.as_str())
        .collect();
    assert!(types.contains("e2ee_envelope"), "types: {types:?}");
    assert!(types.contains("e2ee_backup"), "types: {types:?}");
    assert!(types.contains("e2ee_dev_by_id_index"), "types: {types:?}");

    // Ensure wrapped_key and backup ciphertext are strictly redacted in serialized audit JSON!
    let audit_json = serde_json::to_string(&drift_audit).unwrap();
    assert!(!audit_json.contains(&secret_wrapped));
    assert!(!audit_json.contains(&secret_backup_b64));
    assert!(!audit_json.contains("SUPER_SECRET_BACKUP_CIPHERTEXT_MARKER"));

    // 3. Regression (MEDIUM-3): verify `run_full_audit()` catches BOTH an orphaned
    //    `e2ee_bak_data:{user_id}` blob (meta+PG deleted) and an orphaned
    //    `e2ee_dev_by_id:{device_id}` secondary index entry (primary+PG deleted).
    let orphan_dir = tempfile::tempdir().unwrap();
    let orphan_db_path = orphan_dir.path().join("orphan_audit.db");
    let orphan_store = open_store(&server.db_url, &orphan_db_path).await;
    orphan_store.backfill_custom_db_if_empty().await.unwrap();

    // Remove alice's backup from PG + custom_db meta ONLY, leaving `e2ee_bak_data:{alice}` orphaned.
    sqlx::query("DELETE FROM user_key_backups WHERE user_id = $1")
        .bind(alice.user.id)
        .execute(orphan_store.postgres().pool())
        .await
        .unwrap();
    orphan_store
        .custom_db()
        .debug_delete_raw_key(format!("e2ee_bak:{}", alice.user.id))
        .await
        .unwrap();

    // Remove bob's device from PG + custom_db primary ONLY (envelopes cascade), leaving `e2ee_dev_by_id:{bob_dev}` orphaned.
    sqlx::query("DELETE FROM user_devices WHERE device_id = $1")
        .bind(bob_dev.device_id)
        .execute(orphan_store.postgres().pool())
        .await
        .unwrap();
    orphan_store
        .custom_db()
        .debug_delete_raw_key(format!("e2ee_dev:{}:{}", bob.user.id, bob_dev.device_id))
        .await
        .unwrap();
    orphan_store
        .custom_db()
        .debug_delete_raw_key(format!(
            "e2ee_env:{}:{}:{:020}",
            conv.id, bob_dev.device_id, 1
        ))
        .await
        .unwrap();

    let orphan_audit = orphan_store.run_full_audit().await.unwrap();
    assert!(!orphan_audit.in_sync);
    assert!(
        orphan_audit.discrepancies.iter().any(|d| {
            d.entity_type == "e2ee_backup" && d.issue.contains("orphaned e2ee backup ciphertext")
        }),
        "expected orphaned e2ee_bak_data discrepancy, got: {:?}",
        orphan_audit.discrepancies
    );
    assert!(
        orphan_audit.discrepancies.iter().any(|d| {
            d.entity_type == "e2ee_dev_by_id_index"
                && d.issue.contains("extra e2ee device index entry")
        }),
        "expected orphaned e2ee_dev_by_id discrepancy, got: {:?}",
        orphan_audit.discrepancies
    );
    orphan_store.shutdown().await;

    fresh_store.shutdown().await;
}

#[tokio::test]
async fn e2ee_rate_limits_throttle_backup_burst_with_429() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let token = alice.token.as_str();

    // 20 backup writes within 60s succeed (version 0 -> 20); the 21st is throttled with 429.
    for v in 0..20i64 {
        let resp = server
            .client
            .put(server.url("/api/v1/e2ee/backup"))
            .bearer_auth(token)
            .json(&json!({
                "expected_version": v,
                "nonce": sample_nonce(v as u8),
                "ciphertext": BASE64_STD.encode([v as u8; 32]),
            }))
            .send()
            .await
            .unwrap();
        let expected = if v == 0 {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        assert_eq!(resp.status(), expected, "backup v={v}");
    }

    let throttled = server
        .client
        .put(server.url("/api/v1/e2ee/backup"))
        .bearer_auth(token)
        .json(&json!({
            "expected_version": 20,
            "nonce": sample_nonce(20),
            "ciphertext": BASE64_STD.encode([20u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_error(throttled, StatusCode::TOO_MANY_REQUESTS, "too_many_requests").await;
}

#[tokio::test]
async fn e2ee_v8_to_v9_migration_upgrade_preserves_existing_conversations() {
    let isolated = create_isolated_pg_db().await;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&isolated.db_url)
        .await
        .unwrap();

    // Apply ONLY pre-v9 migrations (0001..=0008) manually.
    let pre_v9_files = [
        include_str!("../../migrations/0001_initial.sql"),
        include_str!("../../migrations/0002_read_cursors.sql"),
        include_str!("../../migrations/0003_attachments.sql"),
        include_str!("../../migrations/0004_auth_passwords.sql"),
        include_str!("../../migrations/0005_group_chats.sql"),
        include_str!("../../migrations/0006_group_history_visibility.sql"),
        include_str!("../../migrations/0007_session_management.sql"),
        include_str!("../../migrations/0008_escape_pre_v2_plaintext_prefixes.sql"),
    ];
    for sql in pre_v9_files {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }

    // Seed pre-v9 users + direct conversation (no current_e2ee_epoch column yet).
    let now = messenger_server::models::utc_now_micros();
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    let conv_id = Uuid::new_v4();
    let direct_key = messenger_server::models::direct_conversation_key(alice_id, bob_id);

    for (uid, name) in [(alice_id, "legacy_alice"), (bob_id, "legacy_bob")] {
        sqlx::query("INSERT INTO users (id, username, created_at) VALUES ($1, $2, $3)")
            .bind(uid)
            .bind(name)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO conversations (id, kind, direct_key, last_seq, created_at)
         VALUES ($1, 'direct', $2, 0, $3)",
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

    // Apply migration 0009 directly (simulating upgrade from v8 -> v9).
    sqlx::raw_sql(include_str!("../../migrations/0009_e2ee_keys.sql"))
        .execute(&pool)
        .await
        .unwrap();

    // Open MirroredStore against a fresh db-engine file and run startup backfill.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("upgraded_v9.db");
    let store = MirroredStore::new(
        PostgresStore::new(pool),
        CustomDbStore::open(&db_path).unwrap(),
        100,
    );
    let summary = store.backfill_custom_db_if_empty().await.unwrap();
    assert_eq!(summary.conversations, 1);

    let conv = store.get_conversation(conv_id).await.unwrap().unwrap();
    assert_eq!(conv.current_e2ee_epoch, 0);

    // Also verify legacy Conversation JSON without `current_e2ee_epoch` deserializes to 0.
    let legacy_json = json!({
        "id": conv_id,
        "kind": "direct",
        "direct_key": direct_key,
        "share_history_with_new_members": false,
        "members": conv.members,
        "last_seq": 0,
        "created_at": conv.created_at.format(&time::format_description::well_known::Rfc3339).unwrap(),
    });
    let deserialized: Conversation = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(deserialized.current_e2ee_epoch, 0);
    assert_eq!(deserialized, conv);

    let audit = store.run_full_audit().await.unwrap();
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    store.shutdown().await;
}

#[tokio::test]
async fn e2ee_mraw_blob_escape_and_encryption_rotation_parity() {
    use messenger_server::crypto::{DataCipher, DataKeyRing};

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let _bob = server.register("bob").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;

    // Upload opaque E2EE blobs that collide with reserved MENC and MRAW magic headers
    // while server-side at-rest encryption is DISABLED (PR33-H1).
    let payloads: [&[u8]; 3] = [
        b"MENC\x010123456789abcdef-opaque-e2ee-blob",
        b"MENC\x02\x02k1-opaque-e2ee-blob-payload",
        b"MRAW\x01-already-starts-with-mraw-header",
    ];
    let mut ids = Vec::new();
    for raw in payloads {
        let resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/blobs", conv.id)))
            .bearer_auth(&alice.token)
            .header("Content-Type", "application/octet-stream")
            .body(raw.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let meta: AttachmentMeta = resp.json().await.unwrap();
        assert_eq!(meta.byte_size, raw.len() as i64);
        assert_eq!(meta.sha256, sha256_hex(raw));

        let dl = server
            .client
            .get(server.url(&format!("/api/v1/attachments/{}", meta.id)))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        let got = dl.bytes().await.unwrap();
        assert_eq!(got.as_ref(), raw);
        ids.push((meta.id, raw));
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);

    // Enabling encryption at rest later and running reencrypt_at_rest_batch rotates
    // the MRAW-escaped blobs cleanly into MENC\x02 without SHA-256 mismatch.
    let ring = DataKeyRing::from_entries(vec![("k1".into(), DataCipher::from_bytes([0x55; 32]))])
        .unwrap();
    let enc_store = server.store.clone().with_key_ring(Some(ring));
    let report = enc_store.reencrypt_at_rest_batch(100, 100).await.unwrap();
    assert!(report.done);
    assert_eq!(report.attachments_reencrypted, 3);
    for (id, raw) in ids {
        let att = enc_store.get_attachment(id).await.unwrap().unwrap();
        assert_eq!(att.data, raw);
    }
    let audit2 = enc_store.run_full_audit().await.unwrap();
    assert!(audit2.in_sync, "post-rotation audit failed: {:?}", audit2.discrepancies);
}

#[tokio::test]
async fn e2ee_p256_validation_root_sig_eviction_and_device_lookup() {
    use messenger_server::models::LAZY_EVICT_REVOKED_DEVICES_THRESHOLD;

    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();

    // 1. Off-curve point rejected on PUT /e2ee/identity (PR33-H2).
    let mut off_curve = [0x11u8; 65];
    off_curve[0] = 0x04;
    let bad_pt = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(alice_tok)
        .json(&json!({ "identity_pub": BASE64_STD.encode(off_curve) }))
        .send()
        .await
        .unwrap();
    assert_error(bad_pt, StatusCode::BAD_REQUEST, "bad_request").await;

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;

    // 2. Forged root_signature (signed by Bob's key instead of Alice's) rejected with 400 (PR33-H3).
    let forged_dev_id = Uuid::new_v4();
    let sign_pub = sample_pubkey(0x11);
    let dh_pub = sample_pubkey(0x12);
    let forged_sig = sign_device_root(0x02, alice.user.id, forged_dev_id, &sign_pub, &dh_pub);
    let forged_resp = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": forged_dev_id,
            "label": "Forged",
            "sign_pub": sign_pub,
            "dh_pub": dh_pub,
            "root_signature": forged_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_error(forged_resp, StatusCode::BAD_REQUEST, "bad_request").await;

    // 3. GET /api/v1/e2ee/devices/{device_id} returns active and soft-revoked devices to peers (PR33-M5).
    let alice_dev = register_device(&server, alice_tok, alice.user.id, 0x01, "Alice Dev", 0x10).await;
    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0x02, "Bob Dev", 0x20).await;
    let conv = server.direct_conversation(alice_tok, "bob").await;

    // Send epoch 1 from alice_dev so alice_dev is referenced as sender_device_id.
    let rot1 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x30), sample_wrapped_key(0x31)),
                signed_new_env(0x10, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x33), sample_wrapped_key(0x34)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot1.status(), StatusCode::CREATED);

    let rev = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev.device_id)))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::OK);

    let peer_lookup: UserDevice = server
        .client
        .get(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev.device_id)))
        .bearer_auth(bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(peer_lookup.device_id, alice_dev.device_id);
    assert!(peer_lookup.revoked_at.is_some());

    // 4. POST /api/v1/e2ee/bundles omits non-existent user UUIDs (PR33-L2).
    let batch: E2eeBundlesResponse = server
        .client
        .post(server.url("/api/v1/e2ee/bundles"))
        .bearer_auth(bob_tok)
        .json(&json!({ "user_ids": [alice.user.id, Uuid::new_v4()] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch.bundles.len(), 1);
    assert_eq!(batch.bundles[0].user_id, alice.user.id);

    // 5. Device cap recovery (PR33-H3): seed revoked unreferenced devices up to LAZY_EVICT_REVOKED_DEVICES_THRESHOLD,
    //    then register a new device via MirroredStore -> oldest unreferenced revoked device is evicted,
    //    referenced `alice_dev` is preserved (ON DELETE RESTRICT), and PG <-> db-engine stay in sync.
    let now = messenger_server::models::utc_now_micros();
    let mut oldest_revoked_id = Uuid::nil();
    for i in 1..LAZY_EVICT_REVOKED_DEVICES_THRESHOLD {
        let dev_id = Uuid::new_v4();
        if i == 1 {
            oldest_revoked_id = dev_id;
        }
        let s_pub = sample_pubkey((i % 200 + 1) as u8);
        let d_pub = sample_pubkey(((i + 7) % 200 + 1) as u8);
        let root_sig = sign_device_root(0x01, alice.user.id, dev_id, &s_pub, &d_pub);
        let dev = UserDevice {
            device_id: dev_id,
            user_id: alice.user.id,
            label: format!("Old Revoked {i}"),
            sign_pub: s_pub,
            dh_pub: d_pub,
            root_signature: root_sig,
            created_at: now - time::Duration::seconds((LAZY_EVICT_REVOKED_DEVICES_THRESHOLD - i) as i64),
            revoked_at: Some(now - time::Duration::seconds((LAZY_EVICT_REVOKED_DEVICES_THRESHOLD - i) as i64)),
        };
        server.store.register_user_device(dev).await.unwrap();
    }
    assert_eq!(
        server
            .store
            .list_user_devices(alice.user.id, true)
            .await
            .unwrap()
            .len(),
        LAZY_EVICT_REVOKED_DEVICES_THRESHOLD
    );

    // Attempting to re-register an existing revoked `device_id` while at the 128-device
    // cap MUST fail with 409 Conflict rather than evicting & resurrecting it.
    let s_reuse = sample_pubkey(0x97);
    let d_reuse = sample_pubkey(0x98);
    let sig_reuse = sign_device_root(0x01, alice.user.id, oldest_revoked_id, &s_reuse, &d_reuse);
    let reuse_resp = server
        .client
        .post(server.url("/api/v1/e2ee/devices"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "device_id": oldest_revoked_id,
            "label": "Resurrection Attempt",
            "sign_pub": s_reuse,
            "dh_pub": d_reuse,
            "root_signature": sig_reuse,
        }))
        .send()
        .await
        .unwrap();
    assert_error(reuse_resp, StatusCode::CONFLICT, "conflict").await;

    // Registering device #129 succeeds by evicting the oldest unreferenced revoked device!
    let fresh_dev =
        register_device(&server, alice_tok, alice.user.id, 0x01, "Recovered Device", 0x99).await;
    assert!(fresh_dev.revoked_at.is_none());
    // Oldest unreferenced revoked device was evicted.
    assert!(
        server
            .store
            .get_user_device(oldest_revoked_id)
            .await
            .unwrap()
            .is_none()
    );
    // Referenced sender device `alice_dev` MUST still exist!
    assert!(
        server
            .store
            .get_user_device(alice_dev.device_id)
            .await
            .unwrap()
            .is_some()
    );
    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn e2ee_min_epoch_rejoin_zero_message_coverage_and_anti_squatting() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;
    let alice_tok = alice.token.as_str();
    let bob_tok = bob.token.as_str();
    let carol_tok = carol.token.as_str();

    publish_identity(&server, alice_tok, 0x01).await;
    publish_identity(&server, bob_tok, 0x02).await;
    publish_identity(&server, carol_tok, 0x03).await;
    let alice_dev = register_device(&server, alice_tok, alice.user.id, 0x01, "Alice", 0x11).await;
    let bob_dev = register_device(&server, bob_tok, bob.user.id, 0x02, "Bob", 0x21).await;
    let carol_dev1 =
        register_device(&server, carol_tok, carol.user.id, 0x03, "Carol 1", 0x31).await;

    // 1. Zero-message group (`last_seq == 0`, `share_history_with_new_members = false`).
    let group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(alice_tok)
        .json(&json!({
            "name": "Zero Msg E2EE",
            "member_ids": [bob.user.id],
            "share_history_with_new_members": false,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 2. Partial active-device coverage (omitting bob_dev) MUST be rejected with 409 Conflict (PR33-H5).
    let partial_rot = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, group.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x40), sample_wrapped_key(0x41)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(partial_rot, StatusCode::CONFLICT, "conflict").await;

    // Rotate to epoch 1 covering both Alice and Bob (still zero messages: last_seq == 0!).
    let rot1 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, group.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x40), sample_wrapped_key(0x41)),
                signed_new_env(0x11, group.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x43), sample_wrapped_key(0x44)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot1.status(), StatusCode::CREATED);

    // 3. Add Carol while last_seq == 0 -> min_e2ee_epoch == 2! Backfilling epoch 1 MUST be forbidden (PR33-H4).
    let add_carol = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({ "user_id": carol.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_carol.status(), StatusCode::OK);

    let leak_epoch1 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_hist_env(0x11, group.id, 1, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x46), sample_wrapped_key(0x47)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(leak_epoch1, StatusCode::FORBIDDEN, "forbidden").await;

    // Rotate to epoch 2 covering Alice, Bob, and Carol.
    let rot2 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({
            "expected_current_epoch": 1,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x11, group.id, 2, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x50), sample_wrapped_key(0x51)),
                signed_new_env(0x11, group.id, 2, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x53), sample_wrapped_key(0x54)),
                signed_new_env(0x11, group.id, 2, alice_dev.device_id, carol_dev1.device_id, sample_pubkey(0x56), sample_wrapped_key(0x57)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot2.status(), StatusCode::CREATED);

    // 4. Anti-squatting self-backfill (PR33-H5): Carol links carol_dev2; malicious peer Bob
    //    squats `(group, epoch 2, carol_dev2)` with garbage; Carol's own device overwrites it!
    let carol_dev2 =
        register_device(&server, carol_tok, carol.user.id, 0x03, "Carol 2", 0x35).await;
    let squat_wrapped = sample_wrapped_key(0xEE);
    let real_wrapped = sample_wrapped_key(0x77);
    let squat_resp: EnvelopesBackfillResponse = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", group.id)))
        .bearer_auth(bob_tok)
        .json(&json!({
            "sender_device_id": bob_dev.device_id,
            "envelopes": [
                signed_hist_env(0x21, group.id, 2, bob_dev.device_id, carol_dev2.device_id, sample_pubkey(0x60), squat_wrapped.clone()),
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(squat_resp.envelopes_created, 1);

    let self_heal_resp: EnvelopesBackfillResponse = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", group.id)))
        .bearer_auth(carol_tok)
        .json(&json!({
            "sender_device_id": carol_dev1.device_id,
            "envelopes": [
                signed_hist_env(0x31, group.id, 2, carol_dev1.device_id, carol_dev2.device_id, sample_pubkey(0x62), real_wrapped.clone()),
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(self_heal_resp.envelopes_created, 1);

    let carol_dev2_envs: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            group.id, carol_dev2.device_id
        )))
        .bearer_auth(carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(carol_dev2_envs.envelopes.len(), 1);
    assert_eq!(carol_dev2_envs.envelopes[0].sender_device_id, carol_dev1.device_id);
    assert_eq!(carol_dev2_envs.envelopes[0].wrapped_key, real_wrapped);

    // 5. Kick Carol -> Carol's envelopes in `group` are purged; re-add Carol -> cannot read epoch 2 (PR33-H4)!
    let kick = server
        .client
        .delete(server.url(&format!(
            "/api/v1/conversations/{}/members/{}",
            group.id, carol.user.id
        )))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(kick.status(), StatusCode::OK);

    let readd = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(alice_tok)
        .json(&json!({ "user_id": carol.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(readd.status(), StatusCode::OK);

    let carol_after_rejoin: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            group.id, carol_dev1.device_id
        )))
        .bearer_auth(carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        carol_after_rejoin.envelopes.is_empty(),
        "re-joined member must not see pre-rejoin envelopes"
    );

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_ws_escaped_32kib_body_and_non_ascii_rejection() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;

    publish_identity(&server, &alice.token, 0xB1).await;
    publish_identity(&server, &bob.token, 0xB2).await;
    let alice_dev = register_device(&server, &alice.token, alice.user.id, 0xB1, "Alice", 0xB3).await;
    let bob_dev = register_device(&server, &bob.token, bob.user.id, 0xB2, "Bob", 0xB4).await;
    let ep1 = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0xB3, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0xB5), sample_wrapped_key(0xB5)),
                signed_new_env(0xB3, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0xB6), sample_wrapped_key(0xB6)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ep1.status(), StatusCode::CREATED);

    // 1. Non-ASCII / control chars in application/x-e2ee-v1 are rejected with 400 (PR33-H6).
    for bad_body in ["{\"ct\":\"emoji🔐\"}", "{\"ct\":\"line1\nline2\"}"] {
        let resp = server
            .client
            .post(server.url("/api/v1/messages"))
            .bearer_auth(&alice.token)
            .json(&json!({
                "conversation_id": conv.id,
                "content_type": E2EE_MESSAGE_CONTENT_TYPE,
                "body": bad_body,
            }))
            .send()
            .await
            .unwrap();
        assert_error(resp, StatusCode::BAD_REQUEST, "bad_request").await;
    }

    // 2. Worst-case JSON-escaped 32 KiB printable-ASCII E2EE body (~64 KiB JSON string!)
    //    succeeds over WebSocket and delivers cleanly to Bob without dropping the socket (PR33-H6).
    let mut alice_ws = server.connect_ws(&alice.token).await;
    let mut bob_ws = server.connect_ws(&bob.token).await;
    let quote_heavy = "\"".repeat(32 * 1024);
    let ws_frame = json!({
        "type": "send_message",
        "conversation_id": conv.id,
        "content_type": E2EE_MESSAGE_CONTENT_TYPE,
        "body": quote_heavy,
        "client_msg_id": "escaped-32k",
    })
    .to_string();
    assert!(ws_frame.len() > 64 * 1024, "escaped frame should exceed 64 KiB");

    alice_ws
        .send(WsMsg::Text(ws_frame.into()))
        .await
        .unwrap();
    let mut got_ack = false;
    for _ in 0..3 {
        match next_ws_frame(&mut alice_ws).await {
            ServerWsMessage::MessageAck {
                client_msg_id,
                message,
            } => {
                assert_eq!(client_msg_id.as_deref(), Some("escaped-32k"));
                assert_eq!(message.body.len(), 32 * 1024);
                got_ack = true;
                break;
            }
            ServerWsMessage::Delivered { .. } => continue,
            other => panic!("expected MessageAck for 32 KiB quote-heavy E2EE body, got {other:?}"),
        }
    }
    assert!(got_ack);
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::Message { message } => {
            assert_eq!(message.body, quote_heavy);
        }
        other => panic!("expected Message for Bob, got {other:?}"),
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
}

#[tokio::test]
async fn e2ee_audit_hardening_self_backfill_plaintext_block_ws_events_and_sender_min_epoch() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;

    publish_identity(&server, &alice.token, 0x11).await;
    publish_identity(&server, &bob.token, 0x22).await;
    publish_identity(&server, &carol.token, 0x33).await;

    let alice_dev1 =
        register_device(&server, &alice.token, alice.user.id, 0x11, "Alice Dev 1", 0x12).await;
    let bob_dev1 =
        register_device(&server, &bob.token, bob.user.id, 0x22, "Bob Dev 1", 0x23).await;
    let carol_dev1 =
        register_device(&server, &carol.token, carol.user.id, 0x33, "Carol Dev 1", 0x34).await;

    // Create a group with Alice & Bob, share_history_with_new_members = false.
    let group: Conversation = server
        .client
        .post(server.url("/api/v1/conversations/group"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "name": "Hardened E2EE Group",
            "member_ids": [bob.user.id],
            "share_history_with_new_members": false,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Connect Bob's WS to verify real-time E2EE device/identity change fanout.
    let mut bob_ws = server.connect_ws(&bob.token).await;

    // 1. Epoch 1 creation by Alice covering Alice Dev 1 & Bob Dev 1.
    let ep1_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev1.device_id,
            "envelopes": [
                signed_new_env(0x12, group.id, 1, alice_dev1.device_id, alice_dev1.device_id, sample_pubkey(0x41), sample_wrapped_key(0x41)),
                signed_new_env(0x12, group.id, 1, alice_dev1.device_id, bob_dev1.device_id, sample_pubkey(0x42), sample_wrapped_key(0x42)),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ep1_resp.status(), StatusCode::CREATED);
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::EpochRotated {
            conversation_id,
            epoch,
            ..
        } => {
            assert_eq!(conversation_id, group.id);
            assert_eq!(epoch, 1);
        }
        other => panic!("expected EpochRotated(1), got {other:?}"),
    }

    // 2. Plaintext HTTP message, WS message, and plaintext image upload are rejected with 409 e2ee_required.
    let plain_http = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "body": "should be rejected as plaintext",
        }))
        .send()
        .await
        .unwrap();
    assert_error(plain_http, StatusCode::CONFLICT, "e2ee_required").await;

    let mut alice_ws = server.connect_ws(&alice.token).await;
    alice_ws
        .send(WsMsg::Text(
            json!({
                "type": "send_message",
                "conversation_id": group.id,
                "body": "plaintext over ws",
                "client_msg_id": "plain-ws-1",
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
            assert_eq!(client_msg_id.as_deref(), Some("plain-ws-1"));
            assert_eq!(code, "e2ee_required");
        }
        other => panic!("expected WS Error(e2ee_required), got {other:?}"),
    }

    // Plaintext PNG upload to /images is rejected with 409 e2ee_required.
    let png_bytes: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
    let img_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/images", group.id)))
        .bearer_auth(&alice.token)
        .body(png_bytes)
        .send()
        .await
        .unwrap();
    assert_error(img_resp, StatusCode::CONFLICT, "e2ee_required").await;

    // Case-insensitive E2EE content_type is accepted and normalized to canonical lowercase.
    let e2ee_msg: Message = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": group.id,
            "content_type": "  APPLICATION/X-E2EE-V1 ",
            "body": "{\"v\":1,\"epoch\":1,\"ct\":\"ok\"}",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(e2ee_msg.content_type, E2EE_MESSAGE_CONTENT_TYPE);
    // Drain Bob's incoming message frame.
    let _ = next_ws_frame(&mut bob_ws).await;

    // 3. Alice registers a second device -> Bob receives real-time E2eeDeviceChanged("registered").
    let alice_dev2 =
        register_device(&server, &alice.token, alice.user.id, 0x11, "Alice Dev 2", 0x13).await;
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::E2eeDeviceChanged {
            user_id,
            device_id,
            action,
        } => {
            assert_eq!(user_id, alice.user.id);
            assert_eq!(device_id, alice_dev2.device_id);
            assert_eq!(action, "registered");
        }
        other => panic!("expected E2eeDeviceChanged(registered), got {other:?}"),
    }

    // 4. Bob squats Alice Dev 2's epoch-1 slot, then Alice rotates to epoch 2 WITH a
    //    self-targeted historical_envelope for Alice Dev 2 (exercises bulk_upsert_self_envelopes
    //    in create_conversation_e2ee_epoch with correct sender_device_id / actor_id order!).
    let squat_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", group.id)))
        .bearer_auth(&bob.token)
        .json(&json!({
            "sender_device_id": bob_dev1.device_id,
            "envelopes": [
                signed_hist_env(0x23, group.id, 1, bob_dev1.device_id, alice_dev2.device_id, sample_pubkey(0x55), sample_wrapped_key(0x55)),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(squat_resp.status(), StatusCode::OK);

    let ep2_resp = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "expected_current_epoch": 1,
            "sender_device_id": alice_dev1.device_id,
            "envelopes": [
                signed_new_env(0x12, group.id, 2, alice_dev1.device_id, alice_dev1.device_id, sample_pubkey(0x61), sample_wrapped_key(0x61)),
                signed_new_env(0x12, group.id, 2, alice_dev1.device_id, alice_dev2.device_id, sample_pubkey(0x62), sample_wrapped_key(0x62)),
                signed_new_env(0x12, group.id, 2, alice_dev1.device_id, bob_dev1.device_id, sample_pubkey(0x63), sample_wrapped_key(0x63)),
            ],
            "historical_envelopes": [
                signed_hist_env(0x12, group.id, 1, alice_dev1.device_id, alice_dev2.device_id, sample_pubkey(0x64), sample_wrapped_key(0x64)),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ep2_resp.status(),
        StatusCode::CREATED,
        "rotating epoch with self-targeted historical_envelopes must succeed"
    );
    // Drain Bob's EpochRotated(2) frame.
    let _ = next_ws_frame(&mut bob_ws).await;

    // Verify Alice Dev 2's epoch-1 envelope is now Alice's own envelope (overwriting Bob's squat).
    let alice_dev2_envs: EnvelopesListResponse = server
        .client
        .get(server.url(&format!(
            "/api/v1/conversations/{}/e2ee/envelopes?device_id={}",
            group.id, alice_dev2.device_id
        )))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ep1_for_dev2 = alice_dev2_envs
        .envelopes
        .iter()
        .find(|e| e.epoch == 1)
        .expect("epoch 1 envelope for alice_dev2");
    assert_eq!(ep1_for_dev2.sender_device_id, alice_dev1.device_id);
    assert_eq!(ep1_for_dev2.wrapped_key, sample_wrapped_key(0x64));

    // 5. Add Carol (restricted: min_e2ee_epoch = 3). Carol CANNOT backfill epoch 1/2
    //    envelopes even targeting Alice's/Bob's devices (sender min_e2ee_epoch check!).
    let add_carol = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/members", group.id)))
        .bearer_auth(&alice.token)
        .json(&json!({ "user_id": carol.user.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_carol.status(), StatusCode::OK);
    // Drain Bob's ConversationUpdated frame.
    let _ = next_ws_frame(&mut bob_ws).await;

    let carol_backfill = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", group.id)))
        .bearer_auth(&carol.token)
        .json(&json!({
            "sender_device_id": carol_dev1.device_id,
            "envelopes": [
                signed_hist_env(0x34, group.id, 1, carol_dev1.device_id, alice_dev1.device_id, sample_pubkey(0x71), sample_wrapped_key(0x71)),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_error(carol_backfill, StatusCode::FORBIDDEN, "forbidden").await;

    let carol_rot_backfill = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", group.id)))
        .bearer_auth(&carol.token)
        .json(&json!({
            "expected_current_epoch": 2,
            "sender_device_id": carol_dev1.device_id,
            "envelopes": [
                signed_new_env(0x34, group.id, 3, carol_dev1.device_id, alice_dev1.device_id, sample_pubkey(0x72), sample_wrapped_key(0x72)),
                signed_new_env(0x34, group.id, 3, carol_dev1.device_id, alice_dev2.device_id, sample_pubkey(0x73), sample_wrapped_key(0x73)),
                signed_new_env(0x34, group.id, 3, carol_dev1.device_id, bob_dev1.device_id, sample_pubkey(0x74), sample_wrapped_key(0x74)),
                signed_new_env(0x34, group.id, 3, carol_dev1.device_id, carol_dev1.device_id, sample_pubkey(0x75), sample_wrapped_key(0x75)),
            ],
            "historical_envelopes": [
                signed_hist_env(0x34, group.id, 2, carol_dev1.device_id, bob_dev1.device_id, sample_pubkey(0x76), sample_wrapped_key(0x76)),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_error(carol_rot_backfill, StatusCode::FORBIDDEN, "forbidden").await;

    // 6. Alice revokes Dev 2 -> Bob receives E2eeDeviceChanged("revoked"),
    //    and Alice resets identity with password -> Bob receives E2eeIdentityChanged.
    let revoke_resp = server
        .client
        .delete(server.url(&format!("/api/v1/e2ee/devices/{}", alice_dev2.device_id)))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::E2eeDeviceChanged {
            user_id,
            device_id,
            action,
        } => {
            assert_eq!(user_id, alice.user.id);
            assert_eq!(device_id, alice_dev2.device_id);
            assert_eq!(action, "revoked");
        }
        other => panic!("expected E2eeDeviceChanged(revoked), got {other:?}"),
    }

    let new_alice_pub = sample_pubkey(0x88);
    let reset_resp = server
        .client
        .put(server.url("/api/v1/e2ee/identity"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "identity_pub": new_alice_pub,
            "reset": true,
            "current_password": TEST_PASSWORD,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    match next_ws_frame(&mut bob_ws).await {
        ServerWsMessage::E2eeIdentityChanged {
            user_id,
            identity_pub,
        } => {
            assert_eq!(user_id, alice.user.id);
            assert_eq!(identity_pub, new_alice_pub);
        }
        other => panic!("expected E2eeIdentityChanged, got {other:?}"),
    }

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
    assert_eq!(server.stats().await.read_mismatches, 0);
}

#[tokio::test]
async fn e2ee_server_envelope_sig_membership_rate_limit_and_validation_throttling() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let eve1 = server.register("eve1").await;
    let eve2 = server.register("eve2").await;

    publish_identity(&server, &alice.token, 0x11).await;
    publish_identity(&server, &bob.token, 0x22).await;
    publish_identity(&server, &eve1.token, 0x33).await;
    publish_identity(&server, &eve2.token, 0x44).await;

    let alice_dev =
        register_device(&server, &alice.token, alice.user.id, 0x11, "Alice Dev", 0x12).await;
    let bob_dev =
        register_device(&server, &bob.token, bob.user.id, 0x22, "Bob Dev", 0x23).await;
    let eve1_dev =
        register_device(&server, &eve1.token, eve1.user.id, 0x33, "Eve1 Dev", 0x34).await;
    let eve2_dev =
        register_device(&server, &eve2.token, eve2.user.id, 0x44, "Eve2 Dev", 0x45).await;

    let conv = server.direct_conversation(&alice.token, "bob").await;

    // 1. Pre-membership per-conversation epoch rate-limit DoS prevention:
    //    Two non-members send 40 requests each (80 total > 60/min conv bucket).
    //    All must get 403 Forbidden (never exhausting the conv bucket), and Alice's
    //    subsequent rotation MUST still succeed with 201 Created.
    for (tok, dev_id) in [(&eve1.token, eve1_dev.device_id), (&eve2.token, eve2_dev.device_id)] {
        for _ in 0..40 {
            let resp = server
                .client
                .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
                .bearer_auth(tok)
                .json(&json!({
                    "expected_current_epoch": 0,
                    "sender_device_id": dev_id,
                    "envelopes": [{
                        "target_device_id": alice_dev.device_id,
                        "ephemeral_pub": sample_pubkey(0x50),
                        "wrapped_key": sample_wrapped_key(0x51),
                        "signature": sample_sig(0x52),
                    }]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
    }

    // 2. Server-side ConversationKeyEnvelope.signature verification:
    //    A stolen session without Alice's device signing key sends a syntactically valid
    //    P-256 signature that does NOT verify against alice_dev.sign_pub -> 400 Bad Request,
    //    and epoch remains 0.
    let forged_rot = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x12, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x60), sample_wrapped_key(0x61)),
                {
                    "target_device_id": bob_dev.device_id,
                    "ephemeral_pub": sample_pubkey(0x62),
                    "wrapped_key": sample_wrapped_key(0x63),
                    // Forged: valid P-256 signature bytes, wrong transcript/key.
                    "signature": sample_sig(0x99),
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_error(forged_rot, StatusCode::BAD_REQUEST, "bad_request").await;

    // Legitimate signed epoch 0 -> 1 succeeds (proving both non-member DoS didn't burn conv
    // bucket AND forged rotation didn't advance epoch).
    let real_rot = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/epochs", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "expected_current_epoch": 0,
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                signed_new_env(0x12, conv.id, 1, alice_dev.device_id, alice_dev.device_id, sample_pubkey(0x60), sample_wrapped_key(0x61)),
                signed_new_env(0x12, conv.id, 1, alice_dev.device_id, bob_dev.device_id, sample_pubkey(0x62), sample_wrapped_key(0x63)),
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(real_rot.status(), StatusCode::CREATED);

    // 3. Forged signature on POST /envelopes (self-backfill path) MUST also be rejected
    //    with 400 Bad Request and cannot permanently brick a device's slot.
    let alice_dev2 =
        register_device(&server, &alice.token, alice.user.id, 0x11, "Alice Dev 2", 0x14).await;
    let forged_backfill = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "sender_device_id": alice_dev.device_id,
            "envelopes": [{
                "epoch": 1,
                "target_device_id": alice_dev2.device_id,
                "ephemeral_pub": sample_pubkey(0x70),
                "wrapped_key": sample_wrapped_key(0x71),
                "signature": sample_sig(0x72),
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_error(forged_backfill, StatusCode::BAD_REQUEST, "bad_request").await;

    // 3b. Duplicate `(epoch, target_device_id)` and out-of-range epochs MUST be rejected
    //     BEFORE running ECDSA verification (proving forged signatures aren't verified first).
    let dup_backfill = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "sender_device_id": alice_dev.device_id,
            "envelopes": [
                {
                    "epoch": 1,
                    "target_device_id": alice_dev2.device_id,
                    "ephemeral_pub": sample_pubkey(0x70),
                    "wrapped_key": sample_wrapped_key(0x71),
                    "signature": sample_sig(0x72),
                },
                {
                    "epoch": 1,
                    "target_device_id": alice_dev2.device_id,
                    "ephemeral_pub": sample_pubkey(0x70),
                    "wrapped_key": sample_wrapped_key(0x71),
                    "signature": sample_sig(0x72),
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_backfill.status(), StatusCode::BAD_REQUEST);
    let dup_body: serde_json::Value = dup_backfill.json().await.unwrap();
    assert!(
        dup_body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("duplicate"),
        "expected pre-dedup rejection before signature verification, got: {dup_body}"
    );

    let oob_backfill = server
        .client
        .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", conv.id)))
        .bearer_auth(&alice.token)
        .json(&json!({
            "sender_device_id": alice_dev.device_id,
            "envelopes": [{
                "epoch": 99,
                "target_device_id": alice_dev2.device_id,
                "ephemeral_pub": sample_pubkey(0x70),
                "wrapped_key": sample_wrapped_key(0x71),
                "signature": sample_sig(0x72),
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(oob_backfill.status(), StatusCode::BAD_REQUEST);
    let oob_body: serde_json::Value = oob_backfill.json().await.unwrap();
    assert!(
        oob_body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("envelope epoch must be between"),
        "expected epoch-bounds rejection before signature verification, got: {oob_body}"
    );

    let busy_err = messenger_server::error::AppError::from(
        messenger_server::storage::StorageError::Busy("busy".into()),
    );
    assert_eq!(busy_err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy_err.code(), "service_unavailable");

    // 4. Rate-limit slots are consumed BEFORE O(N)/2MiB validation:
    //    20 invalid PUT /e2ee/backup requests burn the 20/min backup bucket; the 21st gets 429.
    let mut backup_429 = false;
    for _ in 0..25 {
        let resp = server
            .client
            .put(server.url("/api/v1/e2ee/backup"))
            .bearer_auth(&eve1.token)
            .json(&json!({
                "expected_version": 0,
                "nonce": sample_nonce(0x41),
                "ciphertext": "!!!not-valid-base64!!!",
            }))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            backup_429 = true;
            break;
        }
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    assert!(
        backup_429,
        "invalid PUT /e2ee/backup payloads must still consume backup rate-limit slots"
    );

    // Invalid POST /envelopes requests burn the 60/min per-user E2EE write bucket; 61st gets 429.
    let mut env_429 = false;
    for _ in 0..65 {
        let resp = server
            .client
            .post(server.url(&format!("/api/v1/conversations/{}/e2ee/envelopes", conv.id)))
            .bearer_auth(&bob.token)
            .json(&json!({
                "sender_device_id": bob_dev.device_id,
                "envelopes": [{
                    "epoch": 1,
                    "target_device_id": alice_dev2.device_id,
                    "ephemeral_pub": "not-base64",
                    "wrapped_key": sample_wrapped_key(0x71),
                    "signature": sample_sig(0x72),
                }]
            }))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            env_429 = true;
            break;
        }
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    assert!(
        env_429,
        "invalid POST /envelopes payloads must still consume write rate-limit slots"
    );

    let audit = server.audit().await;
    assert!(audit.in_sync, "audit discrepancies: {:?}", audit.discrepancies);
}
