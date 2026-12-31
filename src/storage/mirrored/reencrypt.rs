use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::models::sha256_hex;
use crate::storage::custom_db::MirrorWrite;
use crate::storage::{ReencryptReport, StorageError, StorageResult};

use super::telemetry::record_write;
use super::{MirroredStore, detached};

/// Sets `cancelled` to `true` if the caller's future is dropped (e.g. HTTP timeout or
/// client disconnect) so the detached batch stops cleanly between rows without ever
/// leaving a PostgreSQL commit unmirrored in `db-engine`.
struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDrop {
    fn new(flag: Arc<AtomicBool>) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

impl MirroredStore {
    /// Re-encrypts up to `max_messages` messages and `max_attachments` attachments that are
    /// not yet encrypted under the active key ID in `self.key_ring`, mirroring every updated
    /// ciphertext 1-for-1 into `db-engine` so PostgreSQL and `db-engine` stay byte-for-byte
    /// identical in [`MirroredStore::run_full_audit`].
    ///
    /// Mutually exclusive with [`MirroredStore::run_full_audit`] and other re-encryption
    /// batches; a concurrent call fails fast with `StorageError::InvalidInput(...)`.
    /// Passing `(0, 0)` performs a read-only progress check returning remaining counts.
    ///
    /// When the final rows finish rotating (`done == true`) and mirroring is enabled, triggers
    /// an online `db-engine` compaction so superseded plaintext or retired-key frames do not
    /// remain on disk in `messenger_custom.db`.
    pub async fn reencrypt_at_rest_batch(
        &self,
        max_messages: usize,
        max_attachments: usize,
    ) -> StorageResult<ReencryptReport> {
        let Some(key_ring) = self.key_ring.clone() else {
            return Err(StorageError::InvalidInput(
                "encryption at rest is not configured; set DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEY"
                    .into(),
            ));
        };

        // Read-only progress probe: return remaining counts immediately without blocking
        // on or contending with an active audit or re-encryption batch.
        if max_messages == 0 && max_attachments == 0 {
            let active_key_id = key_ring.active_kid().to_string();
            let msg_prefix = key_ring.active_message_prefix();
            let att_prefix = key_ring.active_attachment_prefix();
            let pg_rem_msgs = self
                .postgres
                .count_messages_needing_reencrypt(&msg_prefix)
                .await?;
            let pg_rem_atts = self
                .postgres
                .count_attachments_needing_reencrypt(&att_prefix)
                .await?;
            let (remaining_messages, remaining_attachments) = if self.mode.mirrors_writes() {
                let custom_rem_msgs = self
                    .custom_db
                    .list_unrotated_message_ids(msg_prefix)
                    .await?
                    .len() as u64;
                let custom_rem_atts = self
                    .custom_db
                    .list_unrotated_attachment_ids(att_prefix)
                    .await?
                    .len() as u64;
                (
                    pg_rem_msgs.max(custom_rem_msgs),
                    pg_rem_atts.max(custom_rem_atts),
                )
            } else {
                (pg_rem_msgs, pg_rem_atts)
            };
            // Only report `done: true` when no maintenance batch/compaction holds the
            // permit and neither store has unrotated rows remaining.
            let done = self.maintenance_permit.available_permits() > 0
                && remaining_messages == 0
                && remaining_attachments == 0;
            return Ok(ReencryptReport {
                active_key_id,
                messages_reencrypted: 0,
                attachments_reencrypted: 0,
                remaining_messages,
                remaining_attachments,
                done,
            });
        }

        let permit = self
            .maintenance_permit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                StorageError::InvalidInput(
                    "storage audit or re-encryption already in progress".into(),
                )
            })?;

        let cancelled = Arc::new(AtomicBool::new(false));
        let mut cancel_guard = CancelOnDrop::new(Arc::clone(&cancelled));
        let this = self.clone();

        let result = detached(async move {
            let _permit = permit;
            let active_key_id = key_ring.active_kid().to_string();
            let msg_prefix = key_ring.active_message_prefix();
            let att_prefix = key_ring.active_attachment_prefix();

            let mut messages_reencrypted = 0usize;
            if max_messages > 0 {
                let candidates = this
                    .postgres
                    .list_messages_needing_reencrypt(&msg_prefix, max_messages)
                    .await?;
                for (msg_id, conv_id, old_body) in candidates {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    if key_ring.is_message_on_active_key(&old_body) {
                        continue;
                    }
                    let plaintext = Zeroizing::new(
                        key_ring
                            .decrypt_message_body(msg_id, conv_id, &old_body)
                            .map_err(StorageError::Encryption)?,
                    );
                    let new_body = key_ring
                        .encrypt_message_body(msg_id, conv_id, &plaintext)
                        .map_err(StorageError::Encryption)?;
                    drop(plaintext);

                    let conv_guard = this.lock_conversation(conv_id).await;
                    let t0 = Instant::now();
                    let updated = this
                        .postgres
                        .update_message_body_if_matches(msg_id, &old_body, &new_body)
                        .await?;
                    let pg_elapsed = t0.elapsed();

                    if !updated {
                        drop(conv_guard);
                        continue;
                    }

                    let pending = this
                        .enqueue_mirror_write(MirrorWrite::ReencryptMessage {
                            message_id: msg_id,
                            new_body,
                        })
                        .await;
                    drop(conv_guard);

                    if let Some(pending) = pending {
                        let (res, custom_elapsed) = pending.wait().await;
                        let is_err = res.is_err();
                        let err_msg = res.as_ref().err().map(ToString::to_string);
                        record_write(
                            &this.telemetry,
                            "reencrypt_message",
                            msg_id.to_string(),
                            pg_elapsed,
                            custom_elapsed,
                            res,
                        );
                        if is_err {
                            return Err(StorageError::CustomDb(format!(
                                "failed to mirror re-encrypted message '{msg_id}': {}",
                                err_msg.unwrap_or_default()
                            )));
                        }
                    }
                    messages_reencrypted += 1;
                }
            }

            let mut attachments_reencrypted = 0usize;
            if max_attachments > 0 && !cancelled.load(Ordering::Acquire) {
                let att_ids = this
                    .postgres
                    .list_attachment_ids_needing_reencrypt(&att_prefix, max_attachments)
                    .await?;
                for att_id in att_ids {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(att) = this.postgres.get_attachment(att_id).await? else {
                        continue;
                    };
                    if key_ring.is_attachment_on_active_key(&att.data) {
                        continue;
                    }

                    // Offload CPU-heavy SHA-256 + AES-256-GCM decrypt/encrypt to Tokio's
                    // blocking pool so live chat/WS traffic is not stalled, and zeroize
                    // decrypted image bytes immediately after re-encryption.
                    let ring_clone = key_ring.clone();
                    let meta_id = att.meta.id;
                    let conv_id = att.meta.conversation_id;
                    let expected_plain_sha = att.meta.sha256;
                    let old_data = att.data;
                    let (old_data_sha256, new_data) = tokio::task::spawn_blocking(move || {
                        let old_sha: [u8; 32] = Sha256::digest(&old_data).into();
                        let plaintext = Zeroizing::new(
                            ring_clone
                                .decrypt_attachment_bytes(meta_id, conv_id, &old_data)
                                .map_err(StorageError::Encryption)?,
                        );
                        drop(old_data);
                        if sha256_hex(&plaintext) != expected_plain_sha {
                            return Err(StorageError::Encryption(format!(
                                "attachment '{meta_id}' failed SHA-256 integrity check before re-encryption"
                            )));
                        }
                        let reencrypted = ring_clone
                            .encrypt_attachment_bytes(meta_id, conv_id, &plaintext)
                            .map_err(StorageError::Encryption)?;
                        drop(plaintext);
                        Ok::<([u8; 32], Vec<u8>), StorageError>((old_sha, reencrypted))
                    })
                    .await
                    .map_err(|e| StorageError::Join(format!("attachment re-encryption task failed: {e}")))??;

                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }

                    let t0 = Instant::now();
                    let updated = this
                        .postgres
                        .update_attachment_data_if_sha256_matches(
                            meta_id,
                            &old_data_sha256,
                            &new_data,
                        )
                        .await?;
                    let pg_elapsed = t0.elapsed();

                    if !updated {
                        continue;
                    }

                    let pending = this
                        .enqueue_mirror_write(MirrorWrite::ReencryptAttachment {
                            attachment_id: meta_id,
                            new_data,
                        })
                        .await;
                    if let Some(pending) = pending {
                        let (res, custom_elapsed) = pending.wait().await;
                        let is_err = res.is_err();
                        let err_msg = res.as_ref().err().map(ToString::to_string);
                        record_write(
                            &this.telemetry,
                            "reencrypt_attachment",
                            meta_id.to_string(),
                            pg_elapsed,
                            custom_elapsed,
                            res,
                        );
                        if is_err {
                            return Err(StorageError::CustomDb(format!(
                                "failed to mirror re-encrypted attachment '{meta_id}': {}",
                                err_msg.unwrap_or_default()
                            )));
                        }
                    }
                    attachments_reencrypted += 1;
                }
            }

            // Heal any `db-engine` mirror lag (e.g. a prior crash or ENOSPC between a
            // PostgreSQL CAS commit and the `db-engine` mirror write) by copying the
            // already-rotated authoritative ciphertext from PostgreSQL into `db-engine`.
            if this.mode.mirrors_writes() && !cancelled.load(Ordering::Acquire) {
                let _ = this.custom_db.flush().await;

                if messages_reencrypted < max_messages {
                    let lag_msgs = this
                        .custom_db
                        .list_unrotated_message_ids(msg_prefix.clone())
                        .await?;
                    for msg_id in lag_msgs.into_iter().take(max_messages - messages_reencrypted) {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let t0 = Instant::now();
                        let Some(pg_msg) = this.postgres.get_message(msg_id).await? else {
                            continue;
                        };
                        let pg_elapsed = t0.elapsed();
                        if !key_ring.is_message_on_active_key(&pg_msg.body) {
                            continue;
                        }
                        let conv_guard = this.lock_conversation(pg_msg.conversation_id).await;
                        let pending = this
                            .enqueue_mirror_write(MirrorWrite::ReencryptMessage {
                                message_id: msg_id,
                                new_body: pg_msg.body,
                            })
                            .await;
                        drop(conv_guard);
                        if let Some(pending) = pending {
                            let (res, custom_elapsed) = pending.wait().await;
                            let is_err = res.is_err();
                            let err_msg = res.as_ref().err().map(ToString::to_string);
                            record_write(
                                &this.telemetry,
                                "reencrypt_message_heal",
                                msg_id.to_string(),
                                pg_elapsed,
                                custom_elapsed,
                                res,
                            );
                            if is_err {
                                return Err(StorageError::CustomDb(format!(
                                    "failed to heal mirrored message '{msg_id}': {}",
                                    err_msg.unwrap_or_default()
                                )));
                            }
                        }
                        messages_reencrypted += 1;
                    }
                }

                if attachments_reencrypted < max_attachments && !cancelled.load(Ordering::Acquire) {
                    let lag_atts = this
                        .custom_db
                        .list_unrotated_attachment_ids(att_prefix.clone())
                        .await?;
                    for att_id in lag_atts
                        .into_iter()
                        .take(max_attachments - attachments_reencrypted)
                    {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let t0 = Instant::now();
                        let Some(pg_att) = this.postgres.get_attachment(att_id).await? else {
                            continue;
                        };
                        let pg_elapsed = t0.elapsed();
                        if !key_ring.is_attachment_on_active_key(&pg_att.data) {
                            continue;
                        }
                        let pending = this
                            .enqueue_mirror_write(MirrorWrite::ReencryptAttachment {
                                attachment_id: att_id,
                                new_data: pg_att.data,
                            })
                            .await;
                        if let Some(pending) = pending {
                            let (res, custom_elapsed) = pending.wait().await;
                            let is_err = res.is_err();
                            let err_msg = res.as_ref().err().map(ToString::to_string);
                            record_write(
                                &this.telemetry,
                                "reencrypt_attachment_heal",
                                att_id.to_string(),
                                pg_elapsed,
                                custom_elapsed,
                                res,
                            );
                            if is_err {
                                return Err(StorageError::CustomDb(format!(
                                    "failed to heal mirrored attachment '{att_id}': {}",
                                    err_msg.unwrap_or_default()
                                )));
                            }
                        }
                        attachments_reencrypted += 1;
                    }
                }
            }

            let pg_rem_msgs = this
                .postgres
                .count_messages_needing_reencrypt(&msg_prefix)
                .await?;
            let pg_rem_atts = this
                .postgres
                .count_attachments_needing_reencrypt(&att_prefix)
                .await?;
            let (remaining_messages, remaining_attachments) = if this.mode.mirrors_writes() {
                let _ = this.custom_db.flush().await;
                let custom_rem_msgs = this
                    .custom_db
                    .list_unrotated_message_ids(msg_prefix)
                    .await?
                    .len() as u64;
                let custom_rem_atts = this
                    .custom_db
                    .list_unrotated_attachment_ids(att_prefix)
                    .await?
                    .len() as u64;
                (
                    pg_rem_msgs.max(custom_rem_msgs),
                    pg_rem_atts.max(custom_rem_atts),
                )
            } else {
                (pg_rem_msgs, pg_rem_atts)
            };
            let done = remaining_messages == 0 && remaining_attachments == 0;

            // Compact `db-engine` once all rows in both stores are rotated so superseded
            // plaintext or retired-key ciphertext frames are scrubbed from the append-only
            // log on disk. Run even if the caller disconnected after the final row finished.
            if done
                && (max_messages > 0 || max_attachments > 0)
                && this.mode.mirrors_writes()
                && (messages_reencrypted > 0
                    || attachments_reencrypted > 0
                    || this.custom_db.stats().is_ok_and(|s| s.dead_bytes > 0))
            {
                this.custom_db.compact().await?;
            }

            Ok(ReencryptReport {
                active_key_id,
                messages_reencrypted,
                attachments_reencrypted,
                remaining_messages,
                remaining_attachments,
                done,
            })
        })
        .await;

        cancel_guard.disarm();
        result
    }
}
