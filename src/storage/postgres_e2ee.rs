use std::collections::{HashMap, HashSet};

use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    Conversation, ConversationKeyEnvelope, ConversationKind, LAZY_EVICT_REVOKED_DEVICES_THRESHOLD,
    MAX_ACTIVE_DEVICES_PER_USER, MAX_TOTAL_DEVICES_PER_USER, NewKeyEnvelope, UserDevice,
    UserE2eeBundle, UserIdentity, UserKeyBackup, UserKeyBackupMeta, parse_p256_verifying_key_b64,
    verify_device_root_signature, verify_envelope_signature_with_key,
};
use crate::storage::postgres::PostgresStore;
use crate::storage::{
    BackupUpsertResult, DeviceRegisterResult, EpochRotationResult, IdentityUpsertResult,
    StorageError, StorageResult,
};

/// Evicts up to `limit` oldest soft-revoked devices belonging to `user_id` that are
/// NOT referenced as `sender_device_id` in `conversation_key_envelopes`, returning
/// `(evicted_device_ids, evicted_envelopes)` so PostgreSQL and `db-engine` stay 100% in sync.
///
/// Must be called while holding `users WHERE id = $1 FOR UPDATE`.
async fn evict_unreferenced_revoked_devices(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    limit: i64,
) -> StorageResult<(Vec<Uuid>, Vec<(Uuid, i32, Uuid)>)> {
    if limit <= 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    // Select oldest candidate device IDs without locking first, then lock them in
    // strictly ascending `device_id` order so `user_devices` lock order is globally
    // acyclic with `insert_conversation_e2ee_envelopes` and `create_conversation_e2ee_epoch`.
    let candidate_rows = sqlx::query(
        "SELECT d.device_id
         FROM user_devices d
         WHERE d.user_id = $1
           AND d.revoked_at IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM conversation_key_envelopes e
               WHERE e.sender_device_id = d.device_id
           )
         ORDER BY d.revoked_at ASC, d.created_at ASC, d.device_id ASC
         LIMIT $2",
    )
    .bind(user_id)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;

    let candidate_ids: Vec<Uuid> = candidate_rows
        .into_iter()
        .map(|r| r.get("device_id"))
        .collect();
    if candidate_ids.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let doomed_rows = sqlx::query(
        "SELECT d.device_id
         FROM user_devices d
         WHERE d.device_id = ANY($1)
           AND d.user_id = $2
           AND d.revoked_at IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM conversation_key_envelopes e
               WHERE e.sender_device_id = d.device_id
           )
         ORDER BY d.device_id ASC
         FOR UPDATE",
    )
    .bind(&candidate_ids)
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;

    let evicted_device_ids: Vec<Uuid> = doomed_rows.into_iter().map(|r| r.get("device_id")).collect();
    if evicted_device_ids.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    // Explicitly pre-lock and delete envelopes targeting the evicted revoked devices in
    // deterministic primary-key order `(conversation_id, epoch, target_device_id)` so
    // concurrent `remove_conversation_member` purges cannot deadlock, and capture exact
    // deleted keys for `db-engine` mirror parity (PG would otherwise CASCADE them).
    let env_rows = sqlx::query(
        "WITH locked AS MATERIALIZED (
             SELECT conversation_id, epoch, target_device_id
             FROM conversation_key_envelopes
             WHERE target_device_id = ANY($1)
             ORDER BY conversation_id ASC, epoch ASC, target_device_id ASC
             FOR UPDATE
         )
         DELETE FROM conversation_key_envelopes e
         USING locked l
         WHERE e.conversation_id = l.conversation_id
           AND e.epoch = l.epoch
           AND e.target_device_id = l.target_device_id
         RETURNING e.conversation_id, e.epoch, e.target_device_id",
    )
    .bind(&evicted_device_ids)
    .fetch_all(&mut **tx)
    .await?;
    let evicted_envelopes: Vec<(Uuid, i32, Uuid)> = env_rows
        .into_iter()
        .map(|r| {
            (
                r.get("conversation_id"),
                r.get("epoch"),
                r.get("target_device_id"),
            )
        })
        .collect();

    sqlx::query("DELETE FROM user_devices WHERE device_id = ANY($1)")
        .bind(&evicted_device_ids)
        .execute(&mut **tx)
        .await?;

    Ok((evicted_device_ids, evicted_envelopes))
}

impl PostgresStore {
    // ---- Root Identities ----

    /// Publishes or (when `reset == true`) replaces a user's E2EE Root Identity public key.
    ///
    /// On a reset, atomically soft-revokes all active devices owned by `user_id` (preserving
    /// audit history; unreferenced revoked devices are evicted lazily on subsequent
    /// `register_user_device` calls when capacity is reached) and deletes any stale Recovery
    /// Key backup in the same transaction.
    pub async fn upsert_user_identity(
        &self,
        user_id: Uuid,
        identity_pub: &str,
        reset: bool,
        now: OffsetDateTime,
    ) -> StorageResult<IdentityUpsertResult> {
        let mut tx = self.pool().begin().await?;

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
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
                    identity_changed: false,
                    revoked_devices: Vec::new(),
                    evicted_device_ids: Vec::new(),
                    evicted_envelopes: Vec::new(),
                    deleted_backup: false,
                })
            }
            Some(current) if current.identity_pub == identity_pub => {
                tx.commit().await?;
                Ok(IdentityUpsertResult {
                    identity: current,
                    created: false,
                    identity_changed: false,
                    revoked_devices: Vec::new(),
                    evicted_device_ids: Vec::new(),
                    evicted_envelopes: Vec::new(),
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
                    identity_changed: true,
                    revoked_devices,
                    evicted_device_ids: Vec::new(),
                    evicted_envelopes: Vec::new(),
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

    pub async fn register_user_device(
        &self,
        device: &UserDevice,
    ) -> StorageResult<DeviceRegisterResult> {
        let mut tx = self.pool().begin().await?;

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
            .bind(device.user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if user_exists.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound("user not found".into()));
        }

        let identity_row = sqlx::query(
            "SELECT identity_pub FROM user_identities WHERE user_id = $1",
        )
        .bind(device.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(identity_row) = identity_row else {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "publish an E2EE identity key before registering a device".into(),
            ));
        };
        let identity_pub: String = identity_row.get("identity_pub");

        // Verify the ECDSA P-256 `root_signature` server-side against the published
        // Root Identity public key so a compromised session token alone cannot forge
        // cross-signed devices or exhaust device slots.
        if let Err(err) = verify_device_root_signature(
            &identity_pub,
            device.user_id,
            device.device_id,
            &device.sign_pub,
            &device.dh_pub,
            &device.root_signature,
        ) {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(err));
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

        // Reject duplicate `device_id` BEFORE evicting revoked rows so a caller
        // can never resurrect an evicted revoked `device_id` (and keeps
        // 409 Conflict behavior consistent across all device counts).
        let already_exists = sqlx::query("SELECT 1 FROM user_devices WHERE device_id = $1")
            .bind(device.device_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if already_exists {
            tx.rollback().await?;
            return Err(StorageError::AlreadyExists(
                "device_id already exists".into(),
            ));
        }

        // Lazily prune unreferenced soft-revoked devices once total rows cross the soft
        // threshold so normal churn stays compact, while keeping a generous hard total cap
        // (`MAX_TOTAL_DEVICES_PER_USER`) so revoked devices referenced as `sender_device_id`
        // (`ON DELETE RESTRICT`) never prematurely lock out new device registrations.
        let (evicted_device_ids, evicted_envelopes) =
            if total >= LAZY_EVICT_REVOKED_DEVICES_THRESHOLD as i64 {
                let prune_limit = (total - LAZY_EVICT_REVOKED_DEVICES_THRESHOLD as i64 + 1).max(1);
                let (evicted_ids, evicted_envs) =
                    evict_unreferenced_revoked_devices(&mut tx, device.user_id, prune_limit)
                        .await?;
                if total - evicted_ids.len() as i64 >= MAX_TOTAL_DEVICES_PER_USER as i64 {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidInput(format!(
                        "maximum total E2EE devices limit ({MAX_TOTAL_DEVICES_PER_USER}) reached"
                    )));
                }
                (evicted_ids, evicted_envs)
            } else {
                (Vec::new(), Vec::new())
            };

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
                Ok(DeviceRegisterResult {
                    device: device.clone(),
                    evicted_device_ids,
                    evicted_envelopes,
                })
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

    /// Fetches public E2EE bundles (root identity + active devices) for existing users in
    /// `user_ids` inside a single `REPEATABLE READ READ ONLY` snapshot, sorted by `user_id`.
    /// Unknown user IDs are omitted (consistent with `GET /api/v1/e2ee/users/{id}/bundle`).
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

        let existing_users: Vec<Uuid> = sqlx::query(
            "SELECT id FROM users WHERE id = ANY($1) ORDER BY id ASC",
        )
        .bind(&sorted)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|r| r.get("id"))
        .collect();

        if existing_users.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let id_rows = sqlx::query(
            "SELECT user_id, identity_pub, created_at, updated_at
             FROM user_identities
             WHERE user_id = ANY($1)
             ORDER BY user_id ASC",
        )
        .bind(&existing_users)
        .fetch_all(&mut *tx)
        .await?;

        let dev_rows = sqlx::query(
            "SELECT device_id, user_id, label, sign_pub, dh_pub, root_signature, created_at, revoked_at
             FROM user_devices
             WHERE user_id = ANY($1) AND revoked_at IS NULL
             ORDER BY created_at ASC, device_id ASC",
        )
        .bind(&existing_users)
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

        Ok(existing_users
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

        let _ = sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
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

    /// Pre-loads `sender_device.sign_pub` (after verifying conversation existence,
    /// membership, optional epoch preconditions, and active device ownership without
    /// acquiring `FOR UPDATE` / `FOR SHARE` row locks) and verifies all envelope ECDSA
    /// P-256 signatures on Tokio's blocking pool.
    ///
    /// Returns the verified `sender_device.sign_pub` so the subsequent `FOR UPDATE`
    /// transaction can re-assert `(owner == actor_id, revoked_at IS NULL, sign_pub == verified)`
    /// without blocking Tokio worker threads or holding `lock_conversation` / PG locks
    /// during O(N) ECDSA math.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn preverify_conversation_envelopes(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        expected_current_epoch: Option<i32>,
        require_active_epoch: bool,
        new_epoch_envelopes: &[NewKeyEnvelope],
        historical_envelopes: &[NewKeyEnvelope],
    ) -> StorageResult<String> {
        let conv_check = sqlx::query(
            "SELECT
                 c.current_e2ee_epoch,
                 EXISTS(
                     SELECT 1 FROM conversation_members cm
                     WHERE cm.conversation_id = c.id AND cm.user_id = $2
                 ) AS is_member
             FROM conversations c
             WHERE c.id = $1",
        )
        .bind(conversation_id)
        .bind(actor_id)
        .fetch_optional(self.pool())
        .await?;

        let Some(conv_row) = conv_check else {
            return Err(StorageError::NotFound("conversation not found".into()));
        };
        let is_member: bool = conv_row.get("is_member");
        if !is_member {
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }
        let current_epoch: i32 = conv_row.get("current_e2ee_epoch");
        if let Some(expected) = expected_current_epoch
            && expected != current_epoch
        {
            return Err(StorageError::AlreadyExists(format!(
                "epoch conflict: expected {expected}, current is {current_epoch}"
            )));
        }
        if require_active_epoch && current_epoch <= 0 {
            return Err(StorageError::InvalidInput(
                "conversation has no active E2EE epoch yet".into(),
            ));
        }

        // Validate epoch bounds and reject duplicate `(epoch, target_device_id)` pairs
        // BEFORE acquiring a verification permit or running O(N) ECDSA verification, so
        // replaying 2,048 copies of a single envelope fails fast with 400 Bad Request.
        let mut seen_keys: HashSet<(i32, Uuid)> =
            HashSet::with_capacity(new_epoch_envelopes.len() + historical_envelopes.len());
        if expected_current_epoch.is_some() {
            let new_epoch = current_epoch.checked_add(1).ok_or_else(|| {
                StorageError::InvalidInput("conversation E2EE epoch overflow".into())
            })?;
            for env in new_epoch_envelopes {
                if env.epoch != new_epoch {
                    return Err(StorageError::InvalidInput(format!(
                        "new epoch envelope must target epoch {new_epoch}"
                    )));
                }
                if !seen_keys.insert((env.epoch, env.target_device_id)) {
                    return Err(StorageError::InvalidInput(
                        "duplicate target_device_id in new epoch envelopes".into(),
                    ));
                }
            }
            for env in historical_envelopes {
                if env.epoch < 1 || env.epoch > current_epoch {
                    return Err(StorageError::InvalidInput(format!(
                        "historical envelope epoch must be between 1 and {current_epoch}"
                    )));
                }
                if !seen_keys.insert((env.epoch, env.target_device_id)) {
                    return Err(StorageError::InvalidInput(
                        "duplicate (epoch, target_device_id) in historical envelopes".into(),
                    ));
                }
            }
        } else {
            for env in historical_envelopes {
                if env.epoch < 1 || env.epoch > current_epoch {
                    return Err(StorageError::InvalidInput(format!(
                        "envelope epoch must be between 1 and {current_epoch}"
                    )));
                }
                if !seen_keys.insert((env.epoch, env.target_device_id)) {
                    return Err(StorageError::InvalidInput(
                        "duplicate (epoch, target_device_id) in envelopes".into(),
                    ));
                }
            }
        }

        let dev_row = sqlx::query(
            "SELECT user_id, revoked_at, sign_pub
             FROM user_devices
             WHERE device_id = $1",
        )
        .bind(sender_device_id)
        .fetch_optional(self.pool())
        .await?;
        let sender_sign_pub: String = match dev_row {
            Some(row) => {
                let owner_id: Uuid = row.get("user_id");
                let revoked_at: Option<OffsetDateTime> = row.get("revoked_at");
                if owner_id != actor_id || revoked_at.is_some() {
                    return Err(StorageError::Forbidden(
                        "sender_device_id is not an active device belonging to you".into(),
                    ));
                }
                row.get("sign_pub")
            }
            None => {
                return Err(StorageError::Forbidden(
                    "sender_device_id is not an active device belonging to you".into(),
                ));
            }
        };

        const E2EE_SIG_VERIFY_PERMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
        let permit = tokio::time::timeout(
            E2EE_SIG_VERIFY_PERMIT_WAIT,
            std::sync::Arc::clone(self.e2ee_verify_permits()).acquire_owned(),
        )
        .await
        .map_err(|_| {
            StorageError::Busy(
                "E2EE signature verification service is busy; please retry shortly".into(),
            )
        })?
        .map_err(|_| StorageError::Join("E2EE signature verification limiter closed".into()))?;

        let mut to_verify: Vec<NewKeyEnvelope> =
            Vec::with_capacity(new_epoch_envelopes.len() + historical_envelopes.len());
        to_verify.extend_from_slice(new_epoch_envelopes);
        to_verify.extend_from_slice(historical_envelopes);

        let sign_pub_for_task = sender_sign_pub.clone();
        // Move `permit` into the blocking task so client cancellation cannot release
        // concurrency capacity before the blocking thread actually finishes.
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let _permit = permit;
            let verifying_key =
                parse_p256_verifying_key_b64(&sign_pub_for_task, "sender_device.sign_pub")?;
            for env in &to_verify {
                verify_envelope_signature_with_key(
                    &verifying_key,
                    conversation_id,
                    env.epoch,
                    sender_device_id,
                    env.target_device_id,
                    &env.ephemeral_pub,
                    &env.wrapped_key,
                    &env.signature,
                )?;
            }
            Ok(())
        })
        .await
        .map_err(|err| StorageError::Join(err.to_string()))?
        .map_err(StorageError::InvalidInput)?;

        Ok(sender_sign_pub)
    }

    /// Atomically advances a conversation's `current_e2ee_epoch` from
    /// `expected_current_epoch` to `expected_current_epoch + 1` under a `FOR UPDATE`
    /// conversation lock, enforcing:
    /// - complete active-device coverage across all current members (PR33-H5),
    /// - deterministic lock order `conversations -> users (FOR SHARE) -> user_devices (FOR SHARE)`,
    /// - per-member `min_e2ee_epoch` pre-join history protection (PR33-H4).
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
        let verified_sender_sign_pub = self
            .preverify_conversation_envelopes(
                conversation_id,
                actor_id,
                sender_device_id,
                Some(expected_current_epoch),
                false,
                new_epoch_envelopes,
                historical_envelopes,
            )
            .await?;
        self.create_conversation_e2ee_epoch_preverified(
            conversation_id,
            actor_id,
            sender_device_id,
            expected_current_epoch,
            new_epoch_envelopes,
            historical_envelopes,
            &verified_sender_sign_pub,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create_conversation_e2ee_epoch_preverified(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        expected_current_epoch: i32,
        new_epoch_envelopes: &[NewKeyEnvelope],
        historical_envelopes: &[NewKeyEnvelope],
        verified_sender_sign_pub: &str,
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
            "SELECT user_id, min_e2ee_epoch
             FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = Vec::with_capacity(member_rows.len());
        let mut min_epoch_by_user: HashMap<Uuid, i32> = HashMap::with_capacity(member_rows.len());
        for r in member_rows {
            let uid: Uuid = r.get("user_id");
            let min_ep: i32 = r.get("min_e2ee_epoch");
            members.push(uid);
            min_epoch_by_user.insert(uid, min_ep);
        }
        members.sort();

        if !min_epoch_by_user.contains_key(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let current_epoch: i32 = conv_row.get("current_e2ee_epoch");
        let creator_id: Option<Uuid> = conv_row.get("creator_id");
        if expected_current_epoch != current_epoch {
            tx.rollback().await?;
            return Err(StorageError::AlreadyExists(format!(
                "epoch conflict: expected {expected_current_epoch}, current is {current_epoch}"
            )));
        }

        let new_epoch = current_epoch.checked_add(1).ok_or_else(|| {
            StorageError::InvalidInput("conversation E2EE epoch overflow".into())
        })?;

        // Lock all current member `users` rows in ascending UUID order `FOR SHARE` so no
        // concurrent `register_user_device`, `revoke_user_device`, or `upsert_user_identity`
        // can mutate the active device set between reading it and committing this epoch
        // (strictly acyclic lock order: `conversations -> users -> user_devices`, PR33-H5).
        sqlx::query(
            "SELECT id FROM users WHERE id = ANY($1) ORDER BY id ASC FOR SHARE",
        )
        .bind(&members)
        .fetch_all(&mut *tx)
        .await?;

        let active_dev_rows = sqlx::query(
            "SELECT device_id, user_id, sign_pub
             FROM user_devices
             WHERE user_id = ANY($1) AND revoked_at IS NULL
             ORDER BY device_id ASC
             FOR SHARE",
        )
        .bind(&members)
        .fetch_all(&mut *tx)
        .await?;
        let active_devices: HashMap<Uuid, (Uuid, String)> = active_dev_rows
            .into_iter()
            .map(|r| (r.get("device_id"), (r.get("user_id"), r.get("sign_pub"))))
            .collect();

        // Re-assert under FOR SHARE that sender_device_id is still active, owned by
        // actor_id, and bound to the exact `sign_pub` verified off-thread.
        match active_devices.get(&sender_device_id) {
            Some((owner_id, sign_pub)) if *owner_id == actor_id => {
                if sign_pub != verified_sender_sign_pub {
                    tx.rollback().await?;
                    return Err(StorageError::Forbidden(
                        "sender_device_id signing key changed during verification; retry".into(),
                    ));
                }
            }
            _ => {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "sender_device_id is not an active device belonging to you".into(),
                ));
            }
        }

        let mut seen_keys: HashSet<(i32, Uuid)> = HashSet::new();
        let mut covered_new_epoch_devices: HashSet<Uuid> =
            HashSet::with_capacity(new_epoch_envelopes.len());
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
            if !active_devices.contains_key(&env.target_device_id) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "every target_device_id must be an active device of a current conversation member".into(),
                ));
            }
            covered_new_epoch_devices.insert(env.target_device_id);
        }

        // Enforce complete active-device coverage across all current members so a
        // malicious or stale caller cannot silently exclude a peer's device from the
        // new epoch (PR33-H5). Stale callers receive 409 Conflict to refresh bundles.
        if covered_new_epoch_devices.len() != active_devices.len() {
            tx.rollback().await?;
            return Err(StorageError::AlreadyExists(
                "epoch rotation missing envelopes for one or more active member devices; refresh E2EE bundles and retry".into(),
            ));
        }

        let sender_min_epoch = *min_epoch_by_user.get(&actor_id).unwrap_or(&1);

        for env in historical_envelopes {
            if env.epoch < 1 || env.epoch > current_epoch {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "historical envelope epoch must be between 1 and {current_epoch}"
                )));
            }
            if env.epoch < sender_min_epoch {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "cannot backfill historical epoch keys earlier than your own permitted epoch"
                        .into(),
                ));
            }
            if !seen_keys.insert((env.epoch, env.target_device_id)) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "duplicate (epoch, target_device_id) in historical envelopes".into(),
                ));
            }
            match active_devices.get(&env.target_device_id) {
                Some((owner_id, _)) => match min_epoch_by_user.get(owner_id) {
                    Some(&min_ep) if env.epoch >= min_ep => {}
                    Some(_) => {
                        tx.rollback().await?;
                        return Err(StorageError::Forbidden(
                            "cannot backfill pre-join historical epoch keys for a restricted member".into(),
                        ));
                    }
                    None => {
                        tx.rollback().await?;
                        return Err(StorageError::InvalidInput(
                            "every target_device_id must be an active device of a current conversation member".into(),
                        ));
                    }
                },
                None => {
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

        let is_group_owner = creator_id == Some(actor_id);
        let mut insert_only_envelopes: Vec<&NewKeyEnvelope> = new_epoch_envelopes.iter().collect();
        let mut self_historical_envelopes: Vec<&NewKeyEnvelope> = Vec::new();
        let mut owner_peer_historical_envelopes: Vec<&NewKeyEnvelope> = Vec::new();
        for env in historical_envelopes {
            if active_devices.get(&env.target_device_id).map(|(uid, _)| *uid) == Some(actor_id) {
                self_historical_envelopes.push(env);
            } else if is_group_owner {
                owner_peer_historical_envelopes.push(env);
            } else {
                insert_only_envelopes.push(env);
            }
        }
        let mut inserted_envelopes = bulk_insert_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            &insert_only_envelopes,
            now,
        )
        .await?;
        let self_upserted = bulk_upsert_self_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            actor_id,
            &self_historical_envelopes,
            now,
        )
        .await?;
        inserted_envelopes.extend(self_upserted);
        let owner_upserted = bulk_upsert_owner_backfill_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            actor_id,
            &owner_peer_historical_envelopes,
            now,
        )
        .await?;
        inserted_envelopes.extend(owner_upserted);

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
    ///
    /// - Enforces per-member `min_e2ee_epoch` (PR33-H4).
    /// - Verifies each envelope's ECDSA P-256 signature against `sender_device.sign_pub`
    ///   off-thread in `spawn_blocking` before acquiring DB locks, then re-asserts
    ///   `(owner, active, sign_pub)` unchanged under `FOR SHARE`.
    /// - When a user backfills their own device (`target_owner == actor_id`), allows
    ///   overwriting an existing third-party-sent envelope so a malicious peer cannot
    ///   permanently squat a device's `(conv, epoch, target_device_id)` slot (PR33-H5).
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
        let verified_sender_sign_pub = self
            .preverify_conversation_envelopes(
                conversation_id,
                actor_id,
                sender_device_id,
                None,
                true,
                &[],
                envelopes,
            )
            .await?;
        self.insert_conversation_e2ee_envelopes_preverified(
            conversation_id,
            actor_id,
            sender_device_id,
            envelopes,
            &verified_sender_sign_pub,
            now,
        )
        .await
    }

    pub(crate) async fn insert_conversation_e2ee_envelopes_preverified(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        sender_device_id: Uuid,
        envelopes: &[NewKeyEnvelope],
        verified_sender_sign_pub: &str,
        now: OffsetDateTime,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        if envelopes.is_empty() {
            return Err(StorageError::InvalidInput(
                "at least one key envelope is required".into(),
            ));
        }

        let mut tx = self.pool().begin().await?;

        let conv_row = sqlx::query(
            "SELECT current_e2ee_epoch, creator_id FROM conversations WHERE id = $1 FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(conv_row) = conv_row else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("conversation not found".into()));
        };

        let member_rows = sqlx::query(
            "SELECT user_id, min_e2ee_epoch
             FROM conversation_members
             WHERE conversation_id = $1",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let min_epoch_by_user: HashMap<Uuid, i32> = member_rows
            .into_iter()
            .map(|r| (r.get("user_id"), r.get("min_e2ee_epoch")))
            .collect();

        // Check membership BEFORE inspecting `current_e2ee_epoch` so non-members
        // cannot probe whether a conversation has E2EE enabled (LOW-1).
        if !min_epoch_by_user.contains_key(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let current_epoch: i32 = conv_row.get("current_e2ee_epoch");
        let creator_id: Option<Uuid> = conv_row.get("creator_id");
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
            "SELECT device_id, user_id, revoked_at, sign_pub
             FROM user_devices
             WHERE device_id = ANY($1)
             ORDER BY device_id ASC
             FOR SHARE",
        )
        .bind(&all_device_ids)
        .fetch_all(&mut *tx)
        .await?;
        let device_info: HashMap<Uuid, (Uuid, Option<OffsetDateTime>, String)> = dev_rows
            .into_iter()
            .map(|r| {
                (
                    r.get("device_id"),
                    (r.get("user_id"), r.get("revoked_at"), r.get("sign_pub")),
                )
            })
            .collect();

        // Re-assert under FOR SHARE that sender_device_id is still active, owned by
        // actor_id, and bound to the exact `sign_pub` verified off-thread.
        match device_info.get(&sender_device_id) {
            Some((owner_id, None, sign_pub)) if *owner_id == actor_id => {
                if sign_pub != verified_sender_sign_pub {
                    tx.rollback().await?;
                    return Err(StorageError::Forbidden(
                        "sender_device_id signing key changed during verification; retry".into(),
                    ));
                }
            }
            _ => {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "sender_device_id is not an active device belonging to you".into(),
                ));
            }
        }

        let sender_min_epoch = *min_epoch_by_user.get(&actor_id).unwrap_or(&1);
        let is_group_owner = creator_id == Some(actor_id);

        let mut seen_keys: HashSet<(i32, Uuid)> = HashSet::new();
        let mut self_envelopes: Vec<&NewKeyEnvelope> = Vec::new();
        let mut owner_peer_envelopes: Vec<&NewKeyEnvelope> = Vec::new();
        let mut peer_envelopes: Vec<&NewKeyEnvelope> = Vec::new();
        for env in envelopes {
            if env.epoch < 1 || env.epoch > current_epoch {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "envelope epoch must be between 1 and {current_epoch}"
                )));
            }
            if env.epoch < sender_min_epoch {
                tx.rollback().await?;
                return Err(StorageError::Forbidden(
                    "cannot backfill historical epoch keys earlier than your own permitted epoch"
                        .into(),
                ));
            }
            if !seen_keys.insert((env.epoch, env.target_device_id)) {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(
                    "duplicate (epoch, target_device_id) in envelopes".into(),
                ));
            }
            match device_info.get(&env.target_device_id) {
                Some((owner_id, None, _)) => match min_epoch_by_user.get(owner_id) {
                    Some(&min_ep) if env.epoch >= min_ep => {
                        if *owner_id == actor_id {
                            self_envelopes.push(env);
                        } else if is_group_owner {
                            owner_peer_envelopes.push(env);
                        } else {
                            peer_envelopes.push(env);
                        }
                    }
                    Some(_) => {
                        tx.rollback().await?;
                        return Err(StorageError::Forbidden(
                            "cannot backfill pre-join or unauthorized epoch keys for a member restricted from pre-join history".into(),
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

        let mut inserted = bulk_insert_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            &peer_envelopes,
            now,
        )
        .await?;
        let self_upserted = bulk_upsert_self_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            actor_id,
            &self_envelopes,
            now,
        )
        .await?;
        inserted.extend(self_upserted);
        let owner_upserted = bulk_upsert_owner_backfill_envelopes(
            &mut tx,
            conversation_id,
            sender_device_id,
            actor_id,
            &owner_peer_envelopes,
            now,
        )
        .await?;
        inserted.extend(owner_upserted);

        tx.commit().await?;
        Ok(inserted)
    }

    /// Lists up to `limit` key envelopes in `conversation_id` addressed to `target_device_id`
    /// with `epoch > after_epoch` and `epoch >= member.min_e2ee_epoch`, verifying caller
    /// membership and active device ownership.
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

        let member_row = sqlx::query(
            "SELECT min_e2ee_epoch
             FROM conversation_members
             WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(conversation_id)
        .bind(actor_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(member_row) = member_row else {
            tx.commit().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        };
        let min_e2ee_epoch: i32 = member_row.get("min_e2ee_epoch");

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

        let effective_after = after_epoch.max(0).max(min_e2ee_epoch.saturating_sub(1));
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
        .bind(effective_after)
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

        let user_exists = sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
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
        let _ = sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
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

    /// Lists all backup metadata rows computing `byte_size` and `sha256` directly in
    /// PostgreSQL without streaming up to 2 MiB ciphertext blobs per user into RAM (PR33-M2).
    pub async fn list_all_user_key_backup_metas(&self) -> StorageResult<Vec<UserKeyBackupMeta>> {
        let rows = sqlx::query(
            "SELECT user_id, version, nonce,
                    octet_length(ciphertext)::BIGINT AS byte_size,
                    encode(sha256(ciphertext), 'hex') AS sha256,
                    updated_at
             FROM user_key_backups
             ORDER BY user_id ASC",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(row_to_backup_meta).collect())
    }

    /// Returns the subset of `(conversation_id, epoch, target_device_id)` keys that
    /// are currently absent from PostgreSQL `conversation_key_envelopes`. Used while
    /// holding `lock_conversation(conversation_id)` during evicted-envelope mirror
    /// reconciliation so a reused `device_id` with a fresh live envelope is never deleted.
    pub async fn filter_absent_conversation_e2ee_envelopes(
        &self,
        conversation_id: Uuid,
        candidates: &[(Uuid, i32, Uuid)],
    ) -> StorageResult<Vec<(Uuid, i32, Uuid)>> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let epochs: Vec<i32> = candidates.iter().map(|&(_, ep, _)| ep).collect();
        let target_ids: Vec<Uuid> = candidates.iter().map(|&(_, _, dev)| dev).collect();
        let existing_rows = sqlx::query(
            "SELECT cke.epoch, cke.target_device_id
             FROM conversation_key_envelopes cke
             JOIN UNNEST($2::INT[], $3::UUID[]) AS cand(epoch, target_device_id)
               ON cke.epoch = cand.epoch
              AND cke.target_device_id = cand.target_device_id
             WHERE cke.conversation_id = $1",
        )
        .bind(conversation_id)
        .bind(&epochs)
        .bind(&target_ids)
        .fetch_all(self.pool())
        .await?;
        let present: HashSet<(i32, Uuid)> = existing_rows
            .into_iter()
            .map(|r| (r.get("epoch"), r.get("target_device_id")))
            .collect();
        Ok(candidates
            .iter()
            .copied()
            .filter(|&(_, ep, dev)| !present.contains(&(ep, dev)))
            .collect())
    }

    /// Lightweight query returning distinct user IDs sharing at least one conversation
    /// with `user_id`, used for broadcasting E2EE identity/device lifecycle events
    /// without loading conversation summaries or decrypting last-message previews.
    pub async fn list_e2ee_peer_user_ids(&self, user_id: Uuid) -> StorageResult<Vec<Uuid>> {
        let rows = sqlx::query(
            "SELECT DISTINCT cm2.user_id
             FROM conversation_members cm1
             JOIN conversation_members cm2 ON cm2.conversation_id = cm1.conversation_id
             WHERE cm1.user_id = $1
             ORDER BY cm2.user_id ASC",
        )
        .bind(user_id)
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|r| r.get("user_id")).collect())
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

/// Inserts same-owner self-backfill envelopes, allowing a user's own active device to
/// overwrite an existing envelope sent by a third party (anti-squatting, PR33-H5) while
/// staying idempotent if the user already backfilled that slot themselves.
async fn bulk_upsert_self_envelopes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    sender_device_id: Uuid,
    actor_id: Uuid,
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
         ON CONFLICT (conversation_id, epoch, target_device_id) DO UPDATE
         SET sender_device_id = EXCLUDED.sender_device_id,
             ephemeral_pub    = EXCLUDED.ephemeral_pub,
             wrapped_key      = EXCLUDED.wrapped_key,
             signature        = EXCLUDED.signature,
             created_at       = EXCLUDED.created_at
         WHERE NOT EXISTS (
             SELECT 1 FROM user_devices d
             WHERE d.device_id = conversation_key_envelopes.sender_device_id
               AND d.user_id = $9
         )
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
    .bind(actor_id)
    .fetch_all(&mut **tx)
    .await?;

    Ok(rows.into_iter().map(row_to_envelope).collect())
}

/// Inserts historical peer-backfill envelopes authored by the group owner, allowing the
/// group owner to supersede third-party (potentially squatted) envelopes while preserving
/// the target user's own self-envelopes and remaining idempotent across owner retries.
async fn bulk_upsert_owner_backfill_envelopes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    sender_device_id: Uuid,
    owner_user_id: Uuid,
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
         ON CONFLICT (conversation_id, epoch, target_device_id) DO UPDATE
         SET sender_device_id = EXCLUDED.sender_device_id,
             ephemeral_pub    = EXCLUDED.ephemeral_pub,
             wrapped_key      = EXCLUDED.wrapped_key,
             signature        = EXCLUDED.signature,
             created_at       = EXCLUDED.created_at
         WHERE NOT EXISTS (
             SELECT 1
             FROM user_devices sd
             JOIN user_devices td ON td.device_id = conversation_key_envelopes.target_device_id
             WHERE sd.device_id = conversation_key_envelopes.sender_device_id
               AND (sd.user_id = td.user_id OR sd.user_id = $9)
         )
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
    .bind(owner_user_id)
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
    UserKeyBackupMeta {
        user_id: row.get("user_id"),
        version: row.get("version"),
        nonce: row.get("nonce"),
        byte_size: row.get("byte_size"),
        sha256: row.get("sha256"),
        updated_at: row.get("updated_at"),
    }
}
