use super::*;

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
async fn attachment_if_none_match_supports_multitag_wildcard_and_preserves_authz() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let carol = server.register("carol").await;
    let conv = server.direct_conversation(&alice.token, "bob").await;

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
        .header("x-filename", "etag.png")
        .body(png_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);
    let meta: Value = upload.json().await.unwrap();
    let att_id = meta["id"].as_str().unwrap();
    let sha256 = meta["sha256"].as_str().unwrap();

    // Link attachment to a message so Bob is authorized.
    let link = server
        .client
        .post(server.url("/api/v1/messages"))
        .bearer_auth(&alice.token)
        .json(&json!({
            "conversation_id": conv.id,
            "body": "",
            "attachment_id": att_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(link.status(), StatusCode::CREATED);

    let url = server.url(&format!("/api/v1/attachments/{att_id}"));

    // 1. Comma-separated multi-tag list where the second tag matches -> 304.
    let stale_tag = "0".repeat(64);
    let multi_tag = server
        .client
        .get(&url)
        .bearer_auth(&bob.token)
        .header("if-none-match", format!("\"{stale_tag}\", W/\"{sha256}\""))
        .send()
        .await
        .unwrap();
    assert_eq!(multi_tag.status(), StatusCode::NOT_MODIFIED);
    assert!(multi_tag.bytes().await.unwrap().is_empty());

    // 2. Multiple If-None-Match header lines where second header matches -> 304.
    let multi_hdr = server
        .client
        .get(&url)
        .bearer_auth(&bob.token)
        .header("if-none-match", format!("\"{stale_tag}\""))
        .header("if-none-match", format!("\"{sha256}\""))
        .send()
        .await
        .unwrap();
    assert_eq!(multi_hdr.status(), StatusCode::NOT_MODIFIED);

    // 3. Wildcard If-None-Match: * for authorized member -> 304.
    let wildcard = server
        .client
        .get(&url)
        .bearer_auth(&bob.token)
        .header("if-none-match", "*")
        .send()
        .await
        .unwrap();
    assert_eq!(wildcard.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        wildcard.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 4. Unauthorized non-member sending If-None-Match: * or matching hash MUST still receive 403.
    for hdr in ["*", &format!("\"{sha256}\"")] {
        let forbidden = server
            .client
            .get(&url)
            .bearer_auth(&carol.token)
            .header("if-none-match", hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(
            forbidden.status(),
            StatusCode::FORBIDDEN,
            "non-member must receive 403 for If-None-Match: {hdr}"
        );
    }
}

