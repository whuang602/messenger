use std::collections::{BTreeSet, HashMap};

use serde::Serialize;
use uuid::Uuid;

use crate::models::{Conversation, Message, User, UserDevice, sha256_hex, utc_now_micros};
use crate::storage::{AuditDiscrepancy, AuditReport, StorageError, StorageResult};

use super::{
    MirroredStore, decrypt_attachment_bytes_opt, decrypt_message_body_opt, redact_token,
};
use super::telemetry::{
    MAX_AUDIT_DISCREPANCIES, redacted_attachment_summary, redacted_backup_summary, snapshot,
};

impl MirroredStore {
    // ---- Full 1-to-1 Parity Audit ----

    /// Performs an exhaustive 1-to-1 comparison of every user, session,
    /// conversation, message, read cursor, binary attachment, and E2EE record
    /// (`user_identities`, `user_devices`, `conversation_key_envelopes`,
    /// `user_key_backups`) — plus the custom DB secondary indexes (`user_by_name`,
    /// `user_convs`, `user_undelivered`, `e2ee_dev_by_id`) — between PostgreSQL
    /// and `db-engine`.
    ///
    /// Only one audit or re-encryption batch may run at a time; a concurrent call fails
    /// fast with `StorageError::Conflict("storage audit or re-encryption already in progress")`.
    /// Message bodies, raw image bytes, wrapped keys, backup ciphertexts, and session
    /// tokens are redacted from the report.
    pub async fn run_full_audit(&self) -> StorageResult<AuditReport> {
        let _permit = self.maintenance_permit.try_acquire().map_err(|_| {
            StorageError::Conflict("storage audit or re-encryption already in progress".into())
        })?;

        if !self.mode.mirrors_writes() {
            return Err(StorageError::InvalidInput(
                "custom db mirroring is disabled; nothing to audit".into(),
            ));
        }

        // Make sure every mirrored write enqueued before the audit (e.g. in Async
        // mode) has been applied, so we don't report in-flight writes as drift.
        self.custom_db.flush().await?;

        let mut discrepancies = Vec::new();

        // 1. Users (including Argon2id password_hash; redacted in snapshots)
        // Flush after each Postgres read so lock-free custom DB reads observe
        // every mirrored write already enqueued before that Postgres snapshot.
        let pg_creds = self.postgres.list_user_credentials().await?;
        self.custom_db.flush().await?;
        let custom_creds = self.custom_db.list_user_credentials().await?;
        compare_maps(
            "user",
            pg_creds.iter().map(|u| (u.user.id.to_string(), u)).collect(),
            custom_creds
                .iter()
                .map(|u| (u.user.id.to_string(), u))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        let pg_users: Vec<User> = pg_creds.iter().map(|c| c.user.clone()).collect();

        // 2. Sessions (compared by full token; tokens are redacted in all output)
        let pg_sessions = self.postgres.list_sessions().await?;
        self.custom_db.flush().await?;
        let custom_sessions = self.custom_db.list_sessions().await?;
        compare_maps(
            "session",
            pg_sessions.iter().map(|s| (s.token.clone(), s)).collect(),
            custom_sessions.iter().map(|s| (s.token.clone(), s)).collect(),
            redact_token,
            &mut discrepancies,
        );

        // 3. Conversations
        let pg_convs = self.postgres.list_all_conversations().await?;
        self.custom_db.flush().await?;
        let custom_convs = self.custom_db.list_all_conversations().await?;
        compare_maps(
            "conversation",
            pg_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            custom_convs.iter().map(|c| (c.id.to_string(), c)).collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 4. Messages (exact stored parity + at-rest decryptability under configured key ring)
        let pg_msgs = self.postgres.list_all_messages().await?;
        self.custom_db.flush().await?;
        let custom_msgs = self.custom_db.list_all_messages().await?;
        compare_maps(
            "message",
            pg_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            custom_msgs.iter().map(|m| (m.id.to_string(), m)).collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        for msg in &pg_msgs {
            if decrypt_message_body_opt(
                self.key_ring.as_ref(),
                msg.id,
                msg.conversation_id,
                &msg.body,
            )
            .is_err()
            {
                discrepancies.push(AuditDiscrepancy {
                    entity_type: "message".into(),
                    entity_id: msg.id.to_string(),
                    issue: "message body failed at-rest decryption under configured key ring"
                        .into(),
                    postgres_value: snapshot(msg),
                    custom_db_value: None,
                });
            }
        }

        // 5. Read cursors
        let pg_cursors = self.postgres.list_all_read_cursors().await?;
        self.custom_db.flush().await?;
        let custom_cursors = self.custom_db.list_all_read_cursors().await?;
        compare_maps(
            "read_cursor",
            pg_cursors
                .iter()
                .map(|c| (format!("{}:{}", c.conversation_id, c.user_id), c))
                .collect(),
            custom_cursors
                .iter()
                .map(|c| (format!("{}:{}", c.conversation_id, c.user_id), c))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 5b. Member history visibility cutoffs (`visible_from_seq`)
        let pg_visibilities = self.postgres.list_all_member_visibilities().await?;
        self.custom_db.flush().await?;
        let custom_visibilities = self.custom_db.list_all_member_visibilities().await?;
        compare_maps(
            "member_visibility",
            pg_visibilities
                .iter()
                .map(|v| (format!("{}:{}", v.conversation_id, v.user_id), v))
                .collect(),
            custom_visibilities
                .iter()
                .map(|v| (format!("{}:{}", v.conversation_id, v.user_id), v))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 6. Attachments (metadata + exact raw stored byte-for-byte comparison + decrypted SHA-256)
        let pg_att_metas = self.postgres.list_all_attachment_metas().await?;
        self.custom_db.flush().await?;
        let custom_att_metas = self.custom_db.list_all_attachment_metas().await?;
        compare_maps(
            "attachment",
            pg_att_metas.iter().map(|a| (a.id.to_string(), a)).collect(),
            custom_att_metas
                .iter()
                .map(|a| (a.id.to_string(), a))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        for meta in &pg_att_metas {
            let pg_att = self.postgres.get_attachment(meta.id).await?;
            let custom_att = self.custom_db.get_attachment(meta.id).await;
            match (pg_att, custom_att) {
                (Some(pg), Ok(Some(custom))) => {
                    let decrypted_hash_matches = match decrypt_attachment_bytes_opt(
                        self.key_ring.as_ref(),
                        pg.meta.id,
                        pg.meta.conversation_id,
                        &pg.data,
                    ) {
                        Ok(plain) => sha256_hex(&plain) == pg.meta.sha256,
                        Err(_) => false,
                    };
                    if pg.data != custom.data || !decrypted_hash_matches {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "attachment".into(),
                            entity_id: meta.id.to_string(),
                            issue: "attachment raw bytes or SHA-256 mismatch".into(),
                            postgres_value: Some(redacted_attachment_summary(&pg)),
                            custom_db_value: Some(redacted_attachment_summary(&custom)),
                        });
                    }
                }
                (Some(pg), Ok(None)) => {
                    // Metadata discrepancy already recorded if meta was missing, but guard data-only drift.
                    if custom_att_metas.iter().any(|m| m.id == meta.id) {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "attachment".into(),
                            entity_id: meta.id.to_string(),
                            issue: "attachment raw bytes missing in custom db".into(),
                            postgres_value: Some(redacted_attachment_summary(&pg)),
                            custom_db_value: None,
                        });
                    }
                }
                (Some(pg), Err(err)) => {
                    discrepancies.push(AuditDiscrepancy {
                        entity_type: "attachment".into(),
                        entity_id: meta.id.to_string(),
                        issue: format!("custom db attachment read error: {err}"),
                        postgres_value: Some(redacted_attachment_summary(&pg)),
                        custom_db_value: None,
                    });
                }
                (None, _) => {}
            }
        }

        // 7. E2EE Root Identities
        let pg_e2ee_ids = self.postgres.list_all_user_identities().await?;
        self.custom_db.flush().await?;
        let custom_e2ee_ids = self.custom_db.list_all_user_identities().await?;
        compare_maps(
            "e2ee_identity",
            pg_e2ee_ids.iter().map(|i| (i.user_id.to_string(), i)).collect(),
            custom_e2ee_ids
                .iter()
                .map(|i| (i.user_id.to_string(), i))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 8. E2EE Cross-Signed Devices
        let pg_e2ee_devs = self.postgres.list_all_user_devices().await?;
        self.custom_db.flush().await?;
        let custom_e2ee_devs = self.custom_db.list_all_user_devices().await?;
        compare_maps(
            "e2ee_device",
            pg_e2ee_devs
                .iter()
                .map(|d| (d.device_id.to_string(), d))
                .collect(),
            custom_e2ee_devs
                .iter()
                .map(|d| (d.device_id.to_string(), d))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 9. E2EE Conversation Key Envelopes (`wrapped_key` redacted in snapshots)
        let pg_e2ee_envs = self.postgres.list_all_conversation_e2ee_envelopes().await?;
        self.custom_db.flush().await?;
        let custom_e2ee_envs = self.custom_db.list_all_conversation_e2ee_envelopes().await?;
        compare_maps(
            "e2ee_envelope",
            pg_e2ee_envs
                .iter()
                .map(|e| (format!("{}:{}:{}", e.conversation_id, e.epoch, e.target_device_id), e))
                .collect(),
            custom_e2ee_envs
                .iter()
                .map(|e| (format!("{}:{}:{}", e.conversation_id, e.epoch, e.target_device_id), e))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );

        // 10. E2EE Recovery Key Backups (metadata + exact ciphertext byte-for-byte comparison)
        let pg_bak_metas = self.postgres.list_all_user_key_backup_metas().await?;
        self.custom_db.flush().await?;
        let custom_bak_metas = self.custom_db.list_all_user_key_backup_metas().await?;
        compare_maps(
            "e2ee_backup",
            pg_bak_metas
                .iter()
                .map(|b| (b.user_id.to_string(), b))
                .collect(),
            custom_bak_metas
                .iter()
                .map(|b| (b.user_id.to_string(), b))
                .collect(),
            |id| id.to_string(),
            &mut discrepancies,
        );
        for meta in &pg_bak_metas {
            let pg_bak = self.postgres.get_user_key_backup(meta.user_id).await?;
            let custom_bak = self.custom_db.get_user_key_backup(meta.user_id).await;
            match (pg_bak, custom_bak) {
                (Some(pg), Ok(Some(custom))) => {
                    if pg.ciphertext != custom.ciphertext || pg != custom {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "e2ee_backup".into(),
                            entity_id: meta.user_id.to_string(),
                            issue: "e2ee backup ciphertext or metadata mismatch".into(),
                            postgres_value: Some(redacted_backup_summary(&pg)),
                            custom_db_value: Some(redacted_backup_summary(&custom)),
                        });
                    }
                }
                (Some(pg), Ok(None)) => {
                    if custom_bak_metas.iter().any(|m| m.user_id == meta.user_id) {
                        discrepancies.push(AuditDiscrepancy {
                            entity_type: "e2ee_backup".into(),
                            entity_id: meta.user_id.to_string(),
                            issue: "e2ee backup ciphertext bytes missing in custom db".into(),
                            postgres_value: Some(redacted_backup_summary(&pg)),
                            custom_db_value: None,
                        });
                    }
                }
                (Some(pg), Err(err)) => {
                    discrepancies.push(AuditDiscrepancy {
                        entity_type: "e2ee_backup".into(),
                        entity_id: meta.user_id.to_string(),
                        issue: format!("custom db e2ee backup read error: {err}"),
                        postgres_value: Some(redacted_backup_summary(&pg)),
                        custom_db_value: None,
                    });
                }
                (None, _) => {}
            }
        }
        // Check for orphaned `e2ee_bak_data:{user_id}` blobs in `db-engine` with no PG row (MEDIUM-3).
        // Point-recheck live PostgreSQL before flagging so a concurrent backup upload between
        // the PG list and custom_db key scan never produces a false positive (PR33-L4).
        let pg_bak_user_ids: BTreeSet<Uuid> = pg_bak_metas.iter().map(|m| m.user_id).collect();
        for data_user_id in self.custom_db.list_all_e2ee_backup_data_keys().await? {
            if !pg_bak_user_ids.contains(&data_user_id)
                && self.postgres.get_user_key_backup(data_user_id).await?.is_none()
            {
                discrepancies.push(AuditDiscrepancy {
                    entity_type: "e2ee_backup".into(),
                    entity_id: data_user_id.to_string(),
                    issue: "orphaned e2ee backup ciphertext blob in custom db not present in postgres".into(),
                    postgres_value: None,
                    custom_db_value: Some(serde_json::json!({ "user_id": data_user_id, "ciphertext": "<redacted>" })),
                });
            }
        }

        // 11. Secondary indexes
        self.audit_secondary_indexes(
            &pg_users,
            &pg_convs,
            &pg_msgs,
            &pg_e2ee_devs,
            &mut discrepancies,
        )
        .await?;

        let in_sync = discrepancies.is_empty();
        if discrepancies.len() > MAX_AUDIT_DISCREPANCIES {
            let omitted = discrepancies.len() - MAX_AUDIT_DISCREPANCIES;
            discrepancies.truncate(MAX_AUDIT_DISCREPANCIES);
            discrepancies.push(AuditDiscrepancy {
                entity_type: "audit".into(),
                entity_id: "truncated".into(),
                issue: format!("{omitted} additional discrepancies omitted"),
                postgres_value: None,
                custom_db_value: None,
            });
        }

        Ok(AuditReport {
            checked_at: utc_now_micros(),
            in_sync,
            users_checked: pg_users.len(),
            sessions_checked: pg_sessions.len(),
            conversations_checked: pg_convs.len(),
            messages_checked: pg_msgs.len(),
            attachments_checked: pg_att_metas.len(),
            e2ee_identities_checked: pg_e2ee_ids.len(),
            e2ee_devices_checked: pg_e2ee_devs.len(),
            e2ee_envelopes_checked: pg_e2ee_envs.len(),
            e2ee_backups_checked: pg_bak_metas.len(),
            discrepancies,
        })
    }

    async fn audit_secondary_indexes(
        &self,
        pg_users: &[User],
        pg_convs: &[Conversation],
        pg_msgs: &[Message],
        pg_e2ee_devs: &[UserDevice],
        out: &mut Vec<AuditDiscrepancy>,
    ) -> StorageResult<()> {
        let user_ids: Vec<Uuid> = pg_users.iter().map(|u| u.id).collect();

        // user_by_name:{username} -> user id
        let indexed_ids = self
            .custom_db
            .verify_user_by_name(pg_users.iter().map(|u| u.username.clone()).collect())
            .await?;
        for (user, indexed) in pg_users.iter().zip(indexed_ids) {
            if indexed != Some(user.id) {
                out.push(AuditDiscrepancy {
                    entity_type: "user_by_name_index".into(),
                    entity_id: user.id.to_string(),
                    issue: match indexed {
                        None => "username index entry missing in custom db".into(),
                        Some(_) => "username index points at a different user id".into(),
                    },
                    postgres_value: Some(serde_json::json!({
                        "username": user.username,
                        "user_id": user.id,
                    })),
                    custom_db_value: indexed.map(|id| serde_json::json!({ "user_id": id })),
                });
            }
        }

        // user_convs:{user_id} -> conversation ids
        let mut pg_user_convs: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
        for conv in pg_convs {
            for &member in &conv.members {
                pg_user_convs.entry(member).or_default().insert(conv.id);
            }
        }
        let custom_user_convs = self.custom_db.list_user_convs_index(user_ids.clone()).await?;
        for (&user_id, custom) in user_ids.iter().zip(custom_user_convs) {
            let expected = pg_user_convs.remove(&user_id).unwrap_or_default();
            compare_index("user_convs_index", user_id, expected, custom, out);
        }

        // user_undelivered:{user_id} -> undelivered message ids
        let mut pg_undelivered: HashMap<Uuid, BTreeSet<Uuid>> = HashMap::new();
        for msg in pg_msgs {
            if let Some(recipient_id) = msg.recipient_id
                && msg.delivered_at.is_none()
            {
                pg_undelivered.entry(recipient_id).or_default().insert(msg.id);
            }
        }
        let custom_undelivered = self.custom_db.list_undelivered_index(user_ids.clone()).await?;
        for (&user_id, custom) in user_ids.iter().zip(custom_undelivered) {
            let expected = pg_undelivered.remove(&user_id).unwrap_or_default();
            compare_index("user_undelivered_index", user_id, expected, custom, out);
        }

        // e2ee_dev_by_id:{device_id} -> user id (both missing/wrong and extra/orphaned entries)
        let device_ids: Vec<Uuid> = pg_e2ee_devs.iter().map(|d| d.device_id).collect();
        let pg_device_id_set: BTreeSet<Uuid> = device_ids.iter().copied().collect();
        let indexed_device_owners = self
            .custom_db
            .verify_e2ee_device_by_id_index(device_ids)
            .await?;
        for (dev, indexed) in pg_e2ee_devs.iter().zip(indexed_device_owners) {
            if indexed != Some(dev.user_id) {
                out.push(AuditDiscrepancy {
                    entity_type: "e2ee_dev_by_id_index".into(),
                    entity_id: dev.device_id.to_string(),
                    issue: match indexed {
                        None => "e2ee device index entry missing in custom db".into(),
                        Some(_) => "e2ee device index points at a different user id".into(),
                    },
                    postgres_value: Some(serde_json::json!({
                        "device_id": dev.device_id,
                        "user_id": dev.user_id,
                    })),
                    custom_db_value: indexed.map(|id| serde_json::json!({ "user_id": id })),
                });
            }
        }
        for indexed_dev_id in self.custom_db.list_all_e2ee_dev_by_id_keys().await? {
            if !pg_device_id_set.contains(&indexed_dev_id)
                && self.postgres.get_user_device(indexed_dev_id).await?.is_none()
            {
                out.push(AuditDiscrepancy {
                    entity_type: "e2ee_dev_by_id_index".into(),
                    entity_id: indexed_dev_id.to_string(),
                    issue: "extra e2ee device index entry in custom db not present in postgres"
                        .into(),
                    postgres_value: None,
                    custom_db_value: Some(serde_json::json!({ "device_id": indexed_dev_id })),
                });
            }
        }

        Ok(())
    }

    // ---- Internal mirroring helpers ----

}

fn compare_maps<T: PartialEq + Serialize>(
    entity_type: &str,
    pg_map: HashMap<String, &T>,
    custom_map: HashMap<String, &T>,
    display_id: impl Fn(&str) -> String,
    out: &mut Vec<AuditDiscrepancy>,
) {
    for (id, pg_item) in &pg_map {
        match custom_map.get(id) {
            None => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "missing in custom db".into(),
                postgres_value: snapshot(pg_item),
                custom_db_value: None,
            }),
            Some(custom_item) if pg_item != custom_item => out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "value mismatch between postgres and custom db".into(),
                postgres_value: snapshot(pg_item),
                custom_db_value: snapshot(custom_item),
            }),
            Some(_) => {}
        }
    }

    for (id, custom_item) in &custom_map {
        if !pg_map.contains_key(id) {
            out.push(AuditDiscrepancy {
                entity_type: entity_type.to_string(),
                entity_id: display_id(id),
                issue: "extra record in custom db not present in postgres".into(),
                postgres_value: None,
                custom_db_value: snapshot(custom_item),
            });
        }
    }
}

fn compare_index(
    entity_type: &str,
    user_id: Uuid,
    expected: BTreeSet<Uuid>,
    custom: Vec<Uuid>,
    out: &mut Vec<AuditDiscrepancy>,
) {
    let custom: BTreeSet<Uuid> = custom.into_iter().collect();
    if expected == custom {
        return;
    }
    let missing: Vec<Uuid> = expected.difference(&custom).copied().collect();
    let extra: Vec<Uuid> = custom.difference(&expected).copied().collect();
    out.push(AuditDiscrepancy {
        entity_type: entity_type.to_string(),
        entity_id: user_id.to_string(),
        issue: format!(
            "secondary index mismatch: {} missing, {} extra in custom db",
            missing.len(),
            extra.len()
        ),
        postgres_value: snapshot(&serde_json::json!({ "ids": expected, "missing_in_custom_db": missing })),
        custom_db_value: snapshot(&serde_json::json!({ "ids": custom, "extra_in_custom_db": extra })),
    });
}
