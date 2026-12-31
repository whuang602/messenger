use std::collections::{HashMap, HashSet};

use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    Conversation, ConversationKeyEnvelope, ConversationKind, MAX_ACTIVE_DEVICES_PER_USER,
    MAX_TOTAL_DEVICES_PER_USER, NewKeyEnvelope, UserDevice, UserE2eeBundle, UserIdentity,
    UserKeyBackup, UserKeyBackupMeta, sha256_hex,
};
use crate::storage::postgres::PostgresStore;
use crate::storage::{
    BackupUpsertResult, EpochRotationResult, IdentityUpsertResult, StorageError, StorageResult,
};

impl PostgresStore {
    // ---- Root Identities ----

    /// Publishes or (when `reset == true`) replaces a user's E2EE Root Identity public key.
    ///
    /// On a reset, atomically revokes all active devices owned by `user_id` and deletes
    /// any stale Recovery Key backup in the same transaction.
    pub async fn upsert_user_identity(
        &self,
        user_id: Uuid,
        identity_pub: &str,
        reset: bool,
        now: OffsetDateTime,
    ) -> StorageResult<IdentityUpsertResult> {
        let mut tx = self.pool().begin().await?;

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if user_exists.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound("user not found".into()));
        }

        let existing = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             WHERE user_id = $1
             FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .map(row_to_user_identity);

        match existing {
            None => {
                sqlx::query(
                    "INSERT INTO user_identities (user_id, identity_pub, created_at, updated_at)
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(user_id)
                .bind(identity_pub)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(IdentityUpsertResult {
                    identity: UserIdentity {
                        user_id,
                        identity_pub: identity_pub.to_string(),
                        created_at: now,
                        updated_at: now,
                    },
                    created: true,
                    revoked_devices: Vec::new(),
                    deleted_backup: false,
                })
            }
            Some(current) if current.identity_pub == identity_pub => {
                tx.commit().await?;
                Ok(IdentityUpsertResult {
                    identity: current,
                    created: false,
                    revoked_devices: Vec::new(),
                    deleted_backup: false,
                })
            }
            Some(_) if !reset => {
                tx.rollback().await?;
                Err(StorageError::AlreadyExists(
                    "identity key already published; pass reset=true to replace it".into(),
                ))
            }
            Some(current) => {
                sqlx::query(
                    "UPDATE user_identities
                     SET identity_pub = $2, updated_at = $3
                     WHERE user_id = $1",
                )
                .bind(user_id)
                .bind(identity_pub)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                // Pre-lock active devices in deterministic `device_id ASC` order so this
                // bulk revocation cannot deadlock with `ORDER BY device_id ASC FOR SHARE`
                // locks in epoch rotation / envelope backfill transactions.
                sqlx::query(
                    "SELECT device_id
                     FROM user_devices
                     WHERE user_id = $1 AND revoked_at IS NULL
                     ORDER BY device_id ASC
                     FOR UPDATE",
                )
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;

                let revoked_rows = sqlx::query(
                    "UPDATE user_devices
                     SET revoked_at = $2
                     WHERE user_id = $1 AND revoked_at IS NULL
                     RETURNING device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at",
                )
                .bind(user_id)
                .bind(now)
                .fetch_all(&mut *tx)
                .await?;
                let mut revoked_devices: Vec<UserDevice> =
                    revoked_rows.into_iter().map(row_to_user_device).collect();
                revoked_devices.sort_by(|a, b| {
                    a.created_at
                        .cmp(&b.created_at)
                        .then(a.device_id.cmp(&b.device_id))
                });

                let deleted = sqlx::query("DELETE FROM user_key_backups WHERE user_id = $1")
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;

                tx.commit().await?;
                Ok(IdentityUpsertResult {
                    identity: UserIdentity {
                        user_id,
                        identity_pub: identity_pub.to_string(),
                        created_at: current.created_at,
                        updated_at: now,
                    },
                    created: false,
                    revoked_devices,
                    deleted_backup: deleted.rows_affected() > 0,
                })
            }
        }
    }

    pub async fn get_user_identity(&self, user_id: Uuid) -> StorageResult<Option<UserIdentity>> {
        let row = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(row_to_user_identity))
    }

    pub async fn list_all_user_identities(&self) -> StorageResult<Vec<UserIdentity>> {
        let rows = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             ORDER BY user_id ASC",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(row_to_user_identity).collect())
    }

    pub async fn list_all_user_identities_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<UserIdentity>> {
        let rows = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             ORDER BY user_id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows.into_iter().map(row_to_user_identity).collect())
    }

    // ---- Cross-Signed Devices & Public Bundles ----

    pub async fn register_user_device(&self, device: &UserDevice) -> StorageResult<UserDevice> {
        let mut tx = self.pool().begin().await?;

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(device.user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if user_exists.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound("user not found".into()));
        }

        let has_identity =
            sqlx::query("SELECT user_id FROM user_identities WHERE user_id = $1")
                .bind(device.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if has_identity.is_none() {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "publish an E2EE identity key before registering a device".into(),
            ));
        }

        let counts = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS total,
                    COUNT(*) FILTER (WHERE revoked_at IS NULL)::BIGINT AS active
             FROM user_devices
             WHERE user_id = $1",
        )
        .bind(device.user_id)
        .fetch_one(&mut *tx)
        .await?;
        let total: i64 = counts.get("total");
        let active: i64 = counts.get("active");

        if active >= MAX_ACTIVE_DEVICES_PER_USER as i64 {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(format!(
                "maximum active E2EE devices limit ({MAX_ACTIVE_DEVICES_PER_USER}) reached; revoke an unused device first"
            )));
        }
        if total >= MAX_TOTAL_DEVICES_PER_USER as i64 {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(format!(
                "maximum total E2EE devices limit ({MAX_TOTAL_DEVICES_PER_USER}) reached"
            )));
        }

        let insert_res = sqlx::query(
            "INSERT INTO user_devices (device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(device.device_id)
        .bind(device.user_id)
        .bind(&device.label)
        .bind(&device.sign_pub)
        .bind(&device.dh_pub)
        .bind(&device.root_signature)
        .bind(device.created_at)
        .bind(device.revoked_at)
        .execute(&mut *tx)
        .await;

        match insert_res {
            Ok(_) => {
                tx.commit().await?;
                Ok(device.clone())
            }
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                let _ = tx.rollback().await;
                Err(StorageError::AlreadyExists(
                    "device_id already exists".into(),
                ))
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(StorageError::Postgres(err))
            }
        }
    }

    pub async fn get_user_device(&self, device_id: Uuid) -> StorageResult<Option<UserDevice>> {
        let row = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(row_to_user_device))
    }

    pub async fn list_user_devices(
        &self,
        user_id: Uuid,
        include_revoked: bool,
    ) -> StorageResult<Vec<UserDevice>> {
        let rows = if include_revoked {
            sqlx::query(
                "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
                 FROM user_devices
                 WHERE user_id = $1
                 ORDER BY created_at ASC, device_id ASC",
            )
            .bind(user_id)
            .fetch_all(self.pool())
            .await?
        } else {
            sqlx::query(
                "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
                 FROM user_devices
                 WHERE user_id = $1 AND revoked_at IS NULL
                 ORDER BY created_at ASC, device_id ASC",
            )
            .bind(user_id)
            .fetch_all(self.pool())
            .await?
        };
        Ok(rows.into_iter().map(row_to_user_device).collect())
    }

    /// Fetches public E2EE bundles (root identity + active devices) for a batch of
    /// users inside a single `REPEATABLE READ READ ONLY` snapshot, sorted by `user_id`.
    pub async fn list_users_e2ee_bundles(
        &self,
        user_ids: &[Uuid],
    ) -> StorageResult<Vec<UserE2eeBundle>> {
        let mut sorted: Vec<Uuid> = user_ids.to_vec();
        sorted.sort();
        sorted.dedup();
        if sorted.is_empty() {
            return Ok(Vec::new());
        }

        let mut tx = self.begin_repeatable_read_tx().await?;

        let id_rows = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             WHERE user_id = ANY($1)
             ORDER BY user_id ASC",
        )
        .bind(&sorted)
        .fetch_all(&mut *tx)
        .await?;

        let dev_rows = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             WHERE user_id = ANY($1) AND revoked_at IS NULL
             ORDER BY created_at ASC, device_id ASC",
        )
        .bind(&sorted)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let mut identities: HashMap<Uuid, UserIdentity> = id_rows
            .into_iter()
            .map(row_to_user_identity)
            .map(|id| (id.user_id, id))
            .collect();
        let mut devices_by_user: HashMap<Uuid, Vec<UserDevice>> = HashMap::new();
        for dev in dev_rows.into_iter().map(row_to_user_device) {
            devices_by_user.entry(dev.user_id).or_default().push(dev);
        }

        Ok(sorted
            .into_iter()
            .map(|user_id| UserE2eeBundle {
                user_id,
                identity: identities.remove(&user_id),
                devices: devices_by_user.remove(&user_id).unwrap_or_default(),
            })
            .collect())
    }

    pub async fn revoke_user_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> StorageResult<Option<UserDevice>> {
        let mut tx = self.pool().begin().await?;

        let _ = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

        let row = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             WHERE device_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(device_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let mut device = row_to_user_device(row);
        if device.revoked_at.is_none() {
            sqlx::query(
                "UPDATE user_devices
                 SET revoked_at = $3
                 WHERE device_id = $1 AND user_id = $2",
            )
            .bind(device_id)
            .bind(user_id)
            .bind(revoked_at)
            .execute(&mut *tx)
            .await?;
            device.revoked_at = Some(revoked_at);
        }

        tx.commit().await?;
        Ok(Some(device))
    }

    pub async fn list_all_user_devices(&self) -> StorageResult<Vec<UserDevice>> {
        let rows = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             ORDER BY created_at ASC, device_id ASC",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(row_to_user_device).collect())
    }

    pub async fn list_all_user_devices_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<UserDevice>> {
        let rows = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             ORDER BY created_at ASC, device_id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows.into_iter().map(row_to_user_device).collect())
    }

    // ---- Conversation Epochs & Envelopes ----

    /// Atomically advances a conversation's `current_e2ee_epoch` from
    /// `expected_current_epoch` to `expected_current_epoch + 1` under a `FOR UPDATE`
    /// conversation lock, validating membership, active devices, and history visibility.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_conversation_e2ee_epoch(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        expected_current_epoch: i32,
        new_epoch_envelopes: &[NewKeyEnvelope],
        historical_envelopes: &[NewKeyEnvelope],
        now: OffsetDateTime,
    ) -> StorageResult<EpochRotationResult> {
        if new_epoch_envelopes.is_empty() {
            return Err(StorageError::InvalidInput(
                "at least one key envelope is required to rotate an E2EE epoch".into(),
            ));
        }
        if expected_current_epoch < 0 {
            return Err(StorageError::InvalidInput(
                "expected_current_epoch must be non-negative".into(),
            ));
        }

        let mut tx = self.pool().begin().await?;

        let conv_row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members,
                    current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(conv_row) = conv_row else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("conversation not found".into()));
        };

        let member_rows = sqlx::query(
            "SELECT user_id, visible_from_seq
             FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = Vec::with_capacity(member_rows.len());
        let mut visible_from_by_user: HashMap<Uuid, i64> = HashMap::with_capacity(member_rows.len());
        for r in member_rows {
            let uid: Uuid = r.get("user_id");
            let vis: i64 = r.get("visible_from_seq");
            members.push(uid);
            visible_from_by_user.insert(uid, vis);
        }
        members.sort();

        if !visible_from_by_user.contains_key(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let current_epoch: i32 = conv_row.get("current_e2ee_epoch");
        if expected_current_epoch != current_epoch {
            tx.rollback().await?;
            return Err(StorageError::AlreadyExists(format!(
                "epoch conflict: expected {expected_current_epoch}, current is {current_epoch}"
            )));
        }

        let new_epoch = current_epoch.checked_add(1).ok_or_else(|| {
            StorageError::InvalidInput("conversation E2EE epoch overflow".into())
        })?;

        // Lock all referenced devices (sender + targets) in deterministic device_id order
        // with `FOR SHARE` so a concurrent `revoke_user_device` or identity reset cannot
        // commit between our active check and envelope insertion (MEDIUM-1).
        let mut all_device_ids: Vec<Uuid> = new_epoch_envelopes
            .iter()
            .chain(historical_envelopes.iter())
            .map(|e| e.target_device_id)
            .chain(std::iter::once(sender_device_id))
            .collect();
        all_device_ids.sort();
        all_device_ids.dedup();

        let dev_rows = sqlx::query(
            "SELECT device_id, user_id, revoked_at
             FROM user_devices
             WHERE device_id = ANY($1)
             ORDER BY device_id ASC
             FOR SHARE",
        )
        .bind(&all_device_ids)
        .fetch_all(&mut *tx)
        .await?;
        let device_info: HashMap<Uuid, (Uuid, Option<OffsetDateTime>)> = dev_rows
            .into_iter()
            .map(|r| (r.get("device_id"), (r.get("user_id"), r.get("revoked_at"))))
            .collect();

        // Validate sender_device_id belongs to actor_id and is not revoked.
        match device_info.get(&sender_device_id) {
            Some(&(owner_id, None)) if owner_id == actor_id => {}
            _ => {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "sender_device_id is not an active device belonging to you".into(),
                ));
            }
        }

        let mut seen_keys: HashSet<(i32, Uuid)> = HashSet::new();
        for env in new_epoch_envelopes {
            if env.epoch != new_epoch {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "new epoch envelope must target epoch {new_epoch}"
                )));
            }
            if !seen_keys.insert((env.epoch, env.target_device_id)) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "duplicate target_device_id in new epoch envelopes".into(),
                ));
            }
            match device_info.get(&env.target_device_id) {
                Some(&(owner_id, None)) if visible_from_by_user.contains_key(&owner_id) => {}
                _ => {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidInput(
                        "every target_device_id must be an active device of a current conversation member".into(),
                    ));
                }
            }
        }

        for env in historical_envelopes {
            if env.epoch < 1 || env.epoch > current_epoch {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "historical envelope epoch must be between 1 and {current_epoch}"
                )));
            }
            if !seen_keys.insert((env.epoch, env.target_device_id)) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "duplicate (epoch, target_device_id) in historical envelopes".into(),
                ));
            }
            match device_info.get(&env.target_device_id) {
                Some(&(owner_id, None)) => match visible_from_by_user.get(&owner_id) {
                    Some(&0) => {}
                    Some(_) => {
                        tx.rollback().await?;
                        return Err(StorageError::Forbidden(
                            "cannot backfill historical epoch keys for a member restricted from pre-join history".into(),
                        ));
                    }
                    None => {
                        tx.rollback().await?;
                        return Err(StorageError::InvalidInput(
                            "every target_device_id must be an active device of a current conversation member".into(),
                        ));
                    }
                },
                _ => {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidInput(
                        "every target_device_id must be an active device of a current conversation member".into(),
                    ));
                }
            }
        }

        sqlx::query("UPDATE conversations SET current_e2ee_epoch = $2 WHERE id = $1")
            .bind(conversation_id)
            .bind(new_epoch)
            .execute(&mut *tx)
            .await?;

        let all_envelopes: Vec<&NewKeyEnvelope> = new_epoch_envelopes
            .iter()
            .chain(historical_envelopes.iter())
            .collect();
        let inserted_envelopes = bulk_insert_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            &all_envelopes,
            now,
        )
        .await?;

        tx.commit().await?;

        let kind_str: String = conv_row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;
        let conversation = Conversation {
            id: conv_row.get("id"),
            kind,
            direct_key: conv_row.get("direct_key"),
            name: conv_row.get("name"),
            creator_id: conv_row.get("creator_id"),
            share_history_with_new_members: conv_row.get("share_history_with_new_members"),
            current_e2ee_epoch: new_epoch,
            members: members.clone(),
            last_seq: conv_row.get("last_seq"),
            created_at: conv_row.get("created_at"),
        };

        Ok(EpochRotationResult {
            conversation,
            committed_members: members,
            inserted_envelopes,
        })
    }

    /// Backfills envelopes for existing epochs `1..=current_e2ee_epoch` without advancing
    /// `current_e2ee_epoch` (e.g., when a member links a new device or receives shared history).
    pub async fn insert_conversation_e2ee_envelopes(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        envelopes: &[NewKeyEnvelope],
        now: OffsetDateTime,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        if envelopes.is_empty() {
            return Err(StorageError::InvalidInput(
                "at least one key envelope is required".into(),
            ));
        }

        let mut tx = self.pool().begin().await?;

        let conv_row = sqlx::query(
            "SELECT current_e2ee_epoch FROM conversations WHERE id = $1 FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(conv_row) = conv_row else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("conversation not found".into()));
        };

        let member_rows = sqlx::query(
            "SELECT user_id, visible_from_seq
             FROM conversation_members
             WHERE conversation_id = $1",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let visible_from_by_user: HashMap<Uuid, i64> = member_rows
            .into_iter()
            .map(|r| (r.get("user_id"), r.get("visible_from_seq")))
            .collect();

        // Check membership BEFORE inspecting `current_e2ee_epoch` so non-members
        // cannot probe whether a conversation has E2EE enabled (LOW-1).
        if !visible_from_by_user.contains_key(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let current_epoch: i32 = conv_row.get("current_e2ee_epoch");
        if current_epoch <= 0 {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "conversation has no active E2EE epoch yet".into(),
            ));
        }

        // Lock sender + target devices `FOR SHARE` in deterministic order (MEDIUM-1).
        let mut all_device_ids: Vec<Uuid> = envelopes
            .iter()
            .map(|e| e.target_device_id)
            .chain(std::iter::once(sender_device_id))
            .collect();
        all_device_ids.sort();
        all_device_ids.dedup();
        let dev_rows = sqlx::query(
            "SELECT device_id, user_id, revoked_at
             FROM user_devices
             WHERE device_id = ANY($1)
             ORDER BY device_id ASC
             FOR SHARE",
        )
        .bind(&all_device_ids)
        .fetch_all(&mut *tx)
        .await?;
        let device_info: HashMap<Uuid, (Uuid, Option<OffsetDateTime>)> = dev_rows
            .into_iter()
            .map(|r| (r.get("device_id"), (r.get("user_id"), r.get("revoked_at"))))
            .collect();

        match device_info.get(&sender_device_id) {
            Some(&(owner_id, None)) if owner_id == actor_id => {}
            _ => {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "sender_device_id is not an active device belonging to you".into(),
                ));
            }
        }

        // For any target member restricted from pre-join history (`visible_from_seq > 0`),
        // only allow backfilling `(conversation_id, epoch)` if that member ALREADY holds an
        // envelope for that exact epoch on another of their devices (HIGH-1). This allows
        // linking a new device to already-authorized post-join epochs while blocking any
        // attempt to leak a pre-join `current_e2ee_epoch` before the next rotation occurs.
        let mut restricted_target_users: Vec<Uuid> = envelopes
            .iter()
            .filter_map(|e| device_info.get(&e.target_device_id).map(|(uid, _)| *uid))
            .filter(|uid| visible_from_by_user.get(uid).is_some_and(|&vis| vis > 0))
            .collect();
        restricted_target_users.sort();
        restricted_target_users.dedup();

        let existing_restricted_user_epochs: HashSet<(i32, Uuid)> =
            if restricted_target_users.is_empty() {
                HashSet::new()
            } else {
                sqlx::query(
                    "SELECT DISTINCT e.epoch, d.user_id
                     FROM conversation_key_envelopes e
                     INNER JOIN user_devices d ON d.device_id = e.target_device_id
                     WHERE e.conversation_id = $1 AND d.user_id = ANY($2)",
                )
                .bind(conversation_id)
                .bind(&restricted_target_users)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(|r| (r.get("epoch"), r.get("user_id")))
                .collect()
            };

        let mut seen_keys: HashSet<(i32, Uuid)> = HashSet::new();
        for env in envelopes {
            if env.epoch < 1 || env.epoch > current_epoch {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "envelope epoch must be between 1 and {current_epoch}"
                )));
            }
            if !seen_keys.insert((env.epoch, env.target_device_id)) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "duplicate (epoch, target_device_id) in envelopes".into(),
                ));
            }
            match device_info.get(&env.target_device_id) {
                Some(&(owner_id, None)) => match visible_from_by_user.get(&owner_id) {
                    Some(&0) => {}
                    Some(_) => {
                        if !existing_restricted_user_epochs.contains(&(env.epoch, owner_id)) {
                            tx.rollback().await?;
                            return Err(StorageError::Forbidden(
                                "cannot backfill pre-join or unauthorized epoch keys for a member restricted from pre-join history".into(),
                            ));
                        }
                    }
                    None => {
                        tx.rollback().await?;
                        return Err(StorageError::InvalidInput(
                            "every target_device_id must be an active device of a current conversation member".into(),
                        ));
                    }
                },
                _ => {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidInput(
                        "every target_device_id must be an active device of a current conversation member".into(),
                    ));
                }
            }
        }

        let refs: Vec<&NewKeyEnvelope> = envelopes.iter().collect();
        let inserted = bulk_insert_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            &refs,
            now,
        )
        .await?;

        tx.commit().await?;
        Ok(inserted)
    }

    /// Lists up to `limit` key envelopes in `conversation_id` addressed to `target_device_id`
    /// with `epoch > after_epoch`, verifying caller membership and active device ownership.
    pub async fn list_conversation_e2ee_envelopes_for_device(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_device_id: Uuid,
        after_epoch: i32,
        limit: usize,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        let mut tx = self.begin_repeatable_read_tx().await?;

        let conv_exists = sqlx::query("SELECT id FROM conversations WHERE id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut *tx)
            .await?;
        if conv_exists.is_none() {
            tx.commit().await?;
            return Err(StorageError::NotFound("conversation not found".into()));
        }

        let is_member = sqlx::query(
            "SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(conversation_id)
        .bind(actor_id)
        .fetch_optional(&mut *tx)
        .await?;
        if is_member.is_none() {
            tx.commit().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        // Require `revoked_at IS NULL` so revoked devices cannot continue pulling
        // wrapped conversation epoch keys (MEDIUM-2).
        let owns_active_device = sqlx::query(
            "SELECT 1 FROM user_devices
             WHERE device_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(target_device_id)
        .bind(actor_id)
        .fetch_optional(&mut *tx)
        .await?;
        if owns_active_device.is_none() {
            tx.commit().await?;
            return Err(StorageError::Forbidden(
                "device_id is not an active device belonging to the authenticated user".into(),
            ));
        }

        if limit == 0 {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "SELECT conversation_id, epoch, target_device_id, sender_device_id,
                    ephemeral_pub, wrapped_key, signature, created_at
             FROM conversation_key_envelopes
             WHERE conversation_id = $1 AND target_device_id = $2 AND epoch > $3
             ORDER BY epoch ASC
             LIMIT $4",
        )
        .bind(conversation_id)
        .bind(target_device_id)
        .bind(after_epoch.max(0))
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(rows.into_iter().map(row_to_envelope).collect())
    }

    pub async fn list_all_conversation_e2ee_envelopes(
        &self,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        let rows = sqlx::query(
            "SELECT conversation_id, epoch, target_device_id, sender_device_id,
                    ephemeral_pub, wrapped_key, signature, created_at
             FROM conversation_key_envelopes
             ORDER BY conversation_id ASC, epoch ASC, target_device_id ASC",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(row_to_envelope).collect())
    }

    /// Streams `conversation_key_envelopes` in bounded keyset-paginated batches ordered
    /// by `(conversation_id, epoch, target_device_id)` for startup backfill (LOW-2).
    pub async fn list_conversation_e2ee_envelopes_batch_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        after: Option<(Uuid, i32, Uuid)>,
        limit: usize,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        let rows = match after {
            None => {
                sqlx::query(
                    "SELECT conversation_id, epoch, target_device_id, sender_device_id,
                            ephemeral_pub, wrapped_key, signature, created_at
                     FROM conversation_key_envelopes
                     ORDER BY conversation_id ASC, epoch ASC, target_device_id ASC
                     LIMIT $1",
                )
                .bind(limit as i64)
                .fetch_all(&mut **tx)
                .await?
            }
            Some((last_conv, last_epoch, last_dev)) => {
                sqlx::query(
                    "SELECT conversation_id, epoch, target_device_id, sender_device_id,
                            ephemeral_pub, wrapped_key, signature, created_at
                     FROM conversation_key_envelopes
                     WHERE (conversation_id, epoch, target_device_id) > ($1, $2, $3)
                     ORDER BY conversation_id ASC, epoch ASC, target_device_id ASC
                     LIMIT $4",
                )
                .bind(last_conv)
                .bind(last_epoch)
                .bind(last_dev)
                .bind(limit as i64)
                .fetch_all(&mut **tx)
                .await?
            }
        };
        Ok(rows.into_iter().map(row_to_envelope).collect())
    }

    // ---- Recovery Key Backups ----

    /// Creates (`expected_version == 0`) or atomically updates (`expected_version == current`)
    /// a user's encrypted Recovery Key backup. Returns `StorageError::AlreadyExists` (409)
    /// when `expected_version` does not match the current stored version.
    pub async fn upsert_user_key_backup(
        &self,
        user_id: Uuid,
        expected_version: i64,
        nonce: &str,
        ciphertext: &[u8],
        now: OffsetDateTime,
    ) -> StorageResult<BackupUpsertResult> {
        if expected_version < 0 {
            return Err(StorageError::InvalidInput(
                "expected_version must be non-negative".into(),
            ));
        }

        let mut tx = self.pool().begin().await?;

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if user_exists.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound("user not found".into()));
        }

        let existing_version: Option<i64> = sqlx::query(
            "SELECT version FROM user_key_backups WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get("version"));

        match (existing_version, expected_version) {
            (None, 0) => {
                sqlx::query(
                    "INSERT INTO user_key_backups (user_id, version, nonce, ciphertext, updated_at)
                     VALUES ($1, 1, $2, $3, $4)",
                )
                .bind(user_id)
                .bind(nonce)
                .bind(ciphertext)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(BackupUpsertResult {
                    backup: UserKeyBackup {
                        user_id,
                        version: 1,
                        nonce: nonce.to_string(),
                        ciphertext: ciphertext.to_vec(),
                        updated_at: now,
                    },
                    created: true,
                })
            }
            (None, exp) => {
                tx.rollback().await?;
                Err(StorageError::AlreadyExists(format!(
                    "backup version conflict: expected {exp}, current is 0"
                )))
            }
            (Some(curr), exp) if curr == exp => {
                let next_version = curr.checked_add(1).ok_or_else(|| {
                    StorageError::InvalidInput("backup version overflow".into())
                })?;
                sqlx::query(
                    "UPDATE user_key_backups
                     SET version = $2, nonce = $3, ciphertext = $4, updated_at = $5
                     WHERE user_id = $1",
                )
                .bind(user_id)
                .bind(next_version)
                .bind(nonce)
                .bind(ciphertext)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(BackupUpsertResult {
                    backup: UserKeyBackup {
                        user_id,
                        version: next_version,
                        nonce: nonce.to_string(),
                        ciphertext: ciphertext.to_vec(),
                        updated_at: now,
                    },
                    created: false,
                })
            }
            (Some(curr), exp) => {
                tx.rollback().await?;
                Err(StorageError::AlreadyExists(format!(
                    "backup version conflict: expected {exp}, current is {curr}"
                )))
            }
        }
    }

    pub async fn get_user_key_backup(&self, user_id: Uuid) -> StorageResult<Option<UserKeyBackup>> {
        let row = sqlx::query(
            "SELECT user_id, version, nonce, ciphertext, updated_at
             FROM user_key_backups
             WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(row_to_backup))
    }

    pub async fn get_user_key_backup_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: Uuid,
    ) -> StorageResult<Option<UserKeyBackup>> {
        let row = sqlx::query(
            "SELECT user_id, version, nonce, ciphertext, updated_at
             FROM user_key_backups
             WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row.map(row_to_backup))
    }

    pub async fn delete_user_key_backup(&self, user_id: Uuid) -> StorageResult<bool> {
        let mut tx = self.pool().begin().await?;
        let _ = sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM user_key_backups WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_all_user_key_backup_ids_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<Uuid>> {
        let rows = sqlx::query("SELECT user_id FROM user_key_backups ORDER BY user_id ASC")
            .fetch_all(&mut **tx)
            .await?;
        Ok(rows.into_iter().map(|r| r.get("user_id")).collect())
    }

    pub async fn list_all_user_key_backup_metas(&self) -> StorageResult<Vec<UserKeyBackupMeta>> {
        let rows = sqlx::query(
            "SELECT user_id, version, nonce, ciphertext, updated_at
             FROM user_key_backups
             ORDER BY user_id ASC",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(row_to_backup_meta).collect())
    }
}

async fn bulk_insert_envelopes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    sender_device_id: Uuid,
    envelopes: &[&NewKeyEnvelope],
    now: OffsetDateTime,
) -> StorageResult<Vec<ConversationKeyEnvelope>> {
    if envelopes.is_empty() {
        return Ok(Vec::new());
    }
    let epochs: Vec<i32> = envelopes.iter().map(|e| e.epoch).collect();
    let target_ids: Vec<Uuid> = envelopes.iter().map(|e| e.target_device_id).collect();
    let ephemeral_pubs: Vec<&str> = envelopes.iter().map(|e| e.ephemeral_pub.as_str()).collect();
    let wrapped_keys: Vec<&str> = envelopes.iter().map(|e| e.wrapped_key.as_str()).collect();
    let signatures: Vec<&str> = envelopes.iter().map(|e| e.signature.as_str()).collect();

    let rows = sqlx::query(
        "INSERT INTO conversation_key_envelopes
            (conversation_id, epoch, target_device_id, sender_device_id,
             ephemeral_pub, wrapped_key, signature, created_at)
         SELECT $1, u.epoch, u.target_device_id, $2, u.ephemeral_pub, u.wrapped_key, u.signature, $3
         FROM UNNEST($4::INT[], $5::UUID[], $6::TEXT[], $7::TEXT[], $8::TEXT[])
              AS u(epoch, target_device_id, ephemeral_pub, wrapped_key, signature)
         ON CONFLICT (conversation_id, epoch, target_device_id) DO NOTHING
         RETURNING conversation_id, epoch, target_device_id, sender_device_id,
                   ephemeral_pub, wrapped_key, signature, created_at",
    )
    .bind(conversation_id)
    .bind(sender_device_id)
    .bind(now)
    .bind(&epochs)
    .bind(&target_ids)
    .bind(&ephemeral_pubs)
    .bind(&wrapped_keys)
    .bind(&signatures)
    .fetch_all(&mut **tx)
    .await?;

    Ok(rows.into_iter().map(row_to_envelope).collect())
}

fn row_to_user_identity(row: sqlx::postgres::PgRow) -> UserIdentity {
    UserIdentity {
        user_id: row.get("user_id"),
        identity_pub: row.get("identity_pub"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_user_device(row: sqlx::postgres::PgRow) -> UserDevice {
    UserDevice {
        device_id: row.get("device_id"),
        user_id: row.get("user_id"),
        label: row.get("label"),
        sign_pub: row.get("sign_pub"),
        dh_pub: row.get("dh_pub"),
        root_signature: row.get("root_signature"),
        created_at: row.get("created_at"),
        revoked_at: row.get("revoked_at"),
    }
}

fn row_to_envelope(row: sqlx::postgres::PgRow) -> ConversationKeyEnvelope {
    ConversationKeyEnvelope {
        conversation_id: row.get("conversation_id"),
        epoch: row.get("epoch"),
        target_device_id: row.get("target_device_id"),
        sender_device_id: row.get("sender_device_id"),
        ephemeral_pub: row.get("ephemeral_pub"),
        wrapped_key: row.get("wrapped_key"),
        signature: row.get("signature"),
        created_at: row.get("created_at"),
    }
}

fn row_to_backup(row: sqlx::postgres::PgRow) -> UserKeyBackup {
    UserKeyBackup {
        user_id: row.get("user_id"),
        version: row.get("version"),
        nonce: row.get("nonce"),
        ciphertext: row.get("ciphertext"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_backup_meta(row: sqlx::postgres::PgRow) -> UserKeyBackupMeta {
    let ciphertext: Vec<u8> = row.get("ciphertext");
    UserKeyBackupMeta {
        user_id: row.get("user_id"),
        version: row.get("version"),
        nonce: row.get("nonce"),
        byte_size: ciphertext.len() as i64,
        sha256: sha256_hex(&ciphertext),
        updated_at: row.get("updated_at"),
    }
}
