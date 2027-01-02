use std::collections::HashMap;
use std::sync::Arc;

use time::OffsetDateTime;
use tokio::sync::Semaphore;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationKind, ConversationSummary,
    MAX_GROUP_MEMBERS, MemberVisibility, Message, ReadCursor, Session, User, UserCredentials,
    utc_now_micros,
};
use crate::storage::{
    DeliveryUpdate, NewMessage, PasswordRotation, ReadCursorUpdate, StorageError, StorageResult,
};

/// Name of the UNIQUE constraint PostgreSQL generates for `users.username`.
const USERS_USERNAME_KEY: &str = "users_username_key";
/// Fixed PostgreSQL transaction-scoped advisory lock key serializing global
/// attachment quota checks and inserts (`"msg_att_"`).
const ATTACHMENT_QUOTA_ADVISORY_LOCK_KEY: i64 = 0x6D73_675F_6174_745F;
/// Maximum concurrent off-thread E2EE envelope ECDSA P-256 verification tasks so
/// bursts of multi-envelope requests cannot saturate Tokio's blocking pool.
const E2EE_SIG_VERIFY_CONCURRENCY: usize = 8;

#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
    e2ee_verify_permits: Arc<Semaphore>,
}

impl PostgresStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            e2ee_verify_permits: Arc::new(Semaphore::new(E2EE_SIG_VERIFY_CONCURRENCY)),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub(crate) fn e2ee_verify_permits(&self) -> &Arc<Semaphore> {
        &self.e2ee_verify_permits
    }

    pub async fn migrate(&self) -> StorageResult<()> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| StorageError::Postgres(e.into()))?;
        Ok(())
    }

    pub async fn ping(&self) -> StorageResult<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn create_user(&self, user: &User) -> StorageResult<()> {
        self.create_user_with_password(user, None).await
    }

    pub async fn create_user_with_password(
        &self,
        user: &User,
        password_hash: Option<&str>,
    ) -> StorageResult<()> {
        let result = sqlx::query(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(user.id)
        .bind(&user.username)
        .bind(password_hash)
        .bind(user.created_at)
        .execute(&self.pool)
        .await;

        match result {
            Ok(_) => Ok(()),
            // Only a violation of the username UNIQUE constraint means "username taken";
            // any other unique violation (e.g. a primary-key UUID collision) is a real
            // internal error and must not be reported to clients as a username conflict.
            Err(sqlx::Error::Database(db_err))
                if db_err.code().as_deref() == Some("23505")
                    && db_err.constraint() == Some(USERS_USERNAME_KEY) =>
            {
                Err(StorageError::AlreadyExists(format!(
                    "username '{}' is already taken",
                    user.username
                )))
            }
            Err(err) => Err(StorageError::Postgres(err)),
        }
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        let row = sqlx::query("SELECT id, username, created_at FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;

        Ok(row.map(row_to_user))
    }

    pub async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<User>> {
        let row = sqlx::query("SELECT id, username, created_at FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;

        Ok(row.map(row_to_user))
    }

    pub async fn get_user_credentials_by_username(
        &self,
        username: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, created_at FROM users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(row_to_user_credentials))
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        let rows = sqlx::query(
            "SELECT id, username, created_at FROM users ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_user).collect())
    }

    pub async fn list_user_credentials(&self) -> StorageResult<Vec<UserCredentials>> {
        let rows = sqlx::query(
            "SELECT id, username, password_hash, created_at FROM users ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_user_credentials).collect())
    }

    pub async fn update_user_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let row = sqlx::query(
            "UPDATE users
             SET password_hash = $2
             WHERE id = $1
             RETURNING id, username, password_hash, created_at",
        )
        .bind(user_id)
        .bind(password_hash)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(row_to_user_credentials))
    }

    /// Atomically verifies that `current_token_hash` is still an active, unexpired session
    /// for `user_id` and that `users.password_hash` still equals `expected_password_hash`,
    /// then updates `users.password_hash`, revokes all existing sessions for `user_id`, and
    /// optionally inserts a rotated replacement session inside a single PostgreSQL transaction.
    ///
    /// Returns `Ok(None)` (rolling back the transaction) if the caller's session was revoked
    /// or expired, or if `users.password_hash` no longer matches `expected_password_hash`.
    /// Otherwise returns `Ok(Some(deleted_tokens))`.
    pub async fn change_password_and_rotate_sessions(
        &self,
        params: PasswordRotation<'_>,
    ) -> StorageResult<Option<Vec<String>>> {
        let PasswordRotation {
            user_id,
            current_token_hash: caller_token_hash,
            expected_password_hash,
            new_password_hash,
            new_session,
            now,
            idle_cutoff,
        } = params;
        if let Some(session) = new_session
            && session.user_id != user_id
        {
            return Err(StorageError::InvalidInput(
                "rotated session user_id must match target user".into(),
            ));
        }

        let mut tx = self.pool.begin().await?;

        let update_res = sqlx::query(
            "UPDATE users
             SET password_hash = $2
             WHERE id = $1 AND password_hash = $3",
        )
        .bind(user_id)
        .bind(new_password_hash)
        .bind(expected_password_hash)
        .execute(&mut *tx)
        .await?;

        if update_res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }

        let caller_session_ok = sqlx::query(
            "SELECT 1
             FROM sessions
             WHERE token = $1
               AND user_id = $2
               AND expires_at > $3
               AND ($4::timestamptz IS NULL OR last_seen_at > $4)
             FOR UPDATE",
        )
        .bind(caller_token_hash)
        .bind(user_id)
        .bind(now)
        .bind(idle_cutoff)
        .fetch_optional(&mut *tx)
        .await?;

        if caller_session_ok.is_none() {
            tx.rollback().await?;
            return Ok(None);
        }

        let deleted_rows = sqlx::query(
            "DELETE FROM sessions
             WHERE user_id = $1
             RETURNING token",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut deleted_tokens: Vec<String> =
            deleted_rows.into_iter().map(|row| row.get("token")).collect();
        deleted_tokens.sort();

        if let Some(session) = new_session {
            let expires_at = session
                .expires_at
                .unwrap_or_else(|| session.created_at + time::Duration::days(30));
            sqlx::query(
                "INSERT INTO sessions (id, token, user_id, user_agent, created_at, last_seen_at, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(session.id)
            .bind(&session.token)
            .bind(session.user_id)
            .bind(&session.user_agent)
            .bind(session.created_at)
            .bind(session.last_seen_at)
            .bind(expires_at)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(Some(deleted_tokens))
    }

    pub async fn create_session(&self, session: &Session) -> StorageResult<()> {
        let expires_at = session
            .expires_at
            .unwrap_or_else(|| session.created_at + time::Duration::days(30));
        sqlx::query(
            "INSERT INTO sessions (id, token, user_id, user_agent, created_at, last_seen_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(session.id)
        .bind(&session.token)
        .bind(session.user_id)
        .bind(&session.user_agent)
        .bind(session.created_at)
        .bind(session.last_seen_at)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Inserts a session only when `users.password_hash` for `session.user_id` still
    /// matches `expected_password_hash`, preventing a concurrent login verified
    /// against an old password from minting a post-password-change session.
    pub async fn create_session_if_password_hash_matches(
        &self,
        session: &Session,
        expected_password_hash: &str,
    ) -> StorageResult<bool> {
        let expires_at = session
            .expires_at
            .unwrap_or_else(|| session.created_at + time::Duration::days(30));
        let res = sqlx::query(
            "INSERT INTO sessions (id, token, user_id, user_agent, created_at, last_seen_at, expires_at)
             SELECT $1, $2, u.id, $3, $4, $5, $6
             FROM users u
             WHERE u.id = $7 AND u.password_hash = $8",
        )
        .bind(session.id)
        .bind(&session.token)
        .bind(&session.user_agent)
        .bind(session.created_at)
        .bind(session.last_seen_at)
        .bind(expires_at)
        .bind(session.user_id)
        .bind(expected_password_hash)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn get_session(&self, token: &str) -> StorageResult<Option<Session>> {
        let row = sqlx::query(
            "SELECT id, token, user_id, user_agent, created_at, last_seen_at, expires_at
             FROM sessions
             WHERE token = $1",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(row_to_session))
    }

    pub async fn delete_session(&self, token: &str) -> StorageResult<()> {
        sqlx::query("DELETE FROM sessions WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes a single session owned by `user_id` identified by public `session_id`,
    /// returning its deleted `token` hash if found.
    pub async fn delete_session_by_id(
        &self,
        user_id: Uuid,
        session_id: Uuid,
    ) -> StorageResult<Option<String>> {
        let row = sqlx::query(
            "DELETE FROM sessions
             WHERE id = $1 AND user_id = $2
             RETURNING token",
        )
        .bind(session_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.get("token")))
    }

    /// Deletes all sessions owned by `user_id` (optionally preserving `except_token_hash`),
    /// returning the deleted `token` hashes sorted ascending for deterministic processing.
    pub async fn delete_user_sessions(
        &self,
        user_id: Uuid,
        except_token_hash: Option<&str>,
    ) -> StorageResult<Vec<String>> {
        let rows = match except_token_hash {
            Some(keep) => {
                sqlx::query(
                    "DELETE FROM sessions
                     WHERE user_id = $1 AND token <> $2
                     RETURNING token",
                )
                .bind(user_id)
                .bind(keep)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "DELETE FROM sessions
                     WHERE user_id = $1
                     RETURNING token",
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?
            }
        };
        let mut tokens: Vec<String> = rows.into_iter().map(|r| r.get("token")).collect();
        tokens.sort();
        Ok(tokens)
    }

    /// Monotonically advances `last_seen_at` for an active session.
    /// Returns `true` if a row was updated.
    pub async fn touch_session(
        &self,
        token: &str,
        last_seen_at: OffsetDateTime,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE sessions
             SET last_seen_at = $2
             WHERE token = $1 AND last_seen_at < $2",
        )
        .bind(token)
        .bind(last_seen_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Lists all sessions owned by `user_id` sorted newest-first.
    pub async fn list_user_sessions(&self, user_id: Uuid) -> StorageResult<Vec<Session>> {
        let rows = sqlx::query(
            "SELECT id, token, user_id, user_agent, created_at, last_seen_at, expires_at
             FROM sessions
             WHERE user_id = $1
             ORDER BY created_at DESC, id DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_session).collect())
    }

    /// Deletes all sessions whose `expires_at` is at or before `now` (or whose
    /// `last_seen_at` is at or before `idle_cutoff` when set), returning the
    /// deleted `token` hashes sorted ascending so `db-engine` can mirror the exact set.
    pub async fn delete_expired_sessions(
        &self,
        now: OffsetDateTime,
        idle_cutoff: Option<OffsetDateTime>,
    ) -> StorageResult<Vec<String>> {
        let rows = match idle_cutoff {
            Some(cutoff) => {
                sqlx::query(
                    "DELETE FROM sessions
                     WHERE expires_at <= $1 OR last_seen_at <= $2
                     RETURNING token",
                )
                .bind(now)
                .bind(cutoff)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "DELETE FROM sessions
                     WHERE expires_at <= $1
                     RETURNING token",
                )
                .bind(now)
                .fetch_all(&self.pool)
                .await?
            }
        };
        let mut tokens: Vec<String> = rows.into_iter().map(|r| r.get("token")).collect();
        tokens.sort();
        Ok(tokens)
    }

    pub async fn list_sessions(&self) -> StorageResult<Vec<Session>> {
        let rows = sqlx::query(
            "SELECT id, token, user_id, user_agent, created_at, last_seen_at, expires_at
             FROM sessions
             ORDER BY created_at ASC, token ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_session).collect())
    }

    /// Idempotently creates or retrieves a 1-1 direct conversation.
    ///
    /// Returns the authoritative `Conversation` stored in PostgreSQL so the mirror
    /// layer can replicate the exact same ID, members, and timestamp.
    pub async fn get_or_create_direct_conversation(
        &self,
        proposed: &Conversation,
    ) -> StorageResult<Conversation> {
        let direct_key = proposed.direct_key.as_deref().ok_or_else(|| {
            StorageError::InvalidInput("direct conversation must have a direct_key".into())
        })?;

        let mut tx = self.pool.begin().await?;

        let inserted = sqlx::query(
            "INSERT INTO conversations (id, kind, direct_key, last_seq, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (direct_key) DO NOTHING",
        )
        .bind(proposed.id)
        .bind(proposed.kind.as_str())
        .bind(direct_key)
        .bind(proposed.last_seq)
        .bind(proposed.created_at)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE direct_key = $1",
        )
        .bind(direct_key)
        .fetch_one(&mut *tx)
        .await?;

        let conv_id: Uuid = row.get("id");

        if inserted.rows_affected() == 1 {
            for &member_id in &proposed.members {
                sqlx::query(
                    "INSERT INTO conversation_members (conversation_id, user_id, joined_at, visible_from_seq)
                     VALUES ($1, $2, $3, 0)
                     ON CONFLICT (conversation_id, user_id) DO NOTHING",
                )
                .bind(conv_id)
                .bind(member_id)
                .bind(proposed.created_at)
                .execute(&mut *tx)
                .await?;
            }
        }

        let member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conv_id)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let kind_str: String = row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;

        Ok(Conversation {
            id: conv_id,
            kind,
            direct_key: row.get("direct_key"),
            name: row.get("name"),
            creator_id: row.get("creator_id"),
            share_history_with_new_members: row.get("share_history_with_new_members"),
            current_e2ee_epoch: row.get("current_e2ee_epoch"),
            members: member_rows.into_iter().map(|r| r.get("user_id")).collect(),
            last_seq: row.get("last_seq"),
            created_at: row.get("created_at"),
        })
    }

    /// Creates a new group conversation and its initial members inside a single transaction.
    pub async fn create_group_conversation(
        &self,
        conv: &Conversation,
    ) -> StorageResult<Conversation> {
        if conv.kind != ConversationKind::Group {
            return Err(StorageError::InvalidInput(
                "create_group_conversation requires kind = group".into(),
            ));
        }
        if conv.direct_key.is_some() {
            return Err(StorageError::InvalidInput(
                "group conversation must not have a direct_key".into(),
            ));
        }
        let name = conv.name.as_deref().ok_or_else(|| {
            StorageError::InvalidInput("group conversation must have a name".into())
        })?;
        let creator_id = conv.creator_id.ok_or_else(|| {
            StorageError::InvalidInput("group conversation must have a creator_id".into())
        })?;

        let mut members = conv.members.clone();
        members.sort();
        members.dedup();
        if members.is_empty() || members.len() > MAX_GROUP_MEMBERS {
            return Err(StorageError::InvalidInput(format!(
                "group conversation must have between 1 and {MAX_GROUP_MEMBERS} members"
            )));
        }

        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO conversations (id, kind, direct_key, name, creator_id, share_history_with_new_members, last_seq, created_at)
             VALUES ($1, 'group', NULL, $2, $3, $4, $5, $6)",
        )
        .bind(conv.id)
        .bind(name)
        .bind(creator_id)
        .bind(conv.share_history_with_new_members)
        .bind(conv.last_seq)
        .bind(conv.created_at)
        .execute(&mut *tx)
        .await?;

        for &member_id in &members {
            let role = if member_id == creator_id {
                "owner"
            } else {
                "member"
            };
            sqlx::query(
                "INSERT INTO conversation_members (conversation_id, user_id, joined_at, role, last_read_seq, visible_from_seq)
                 VALUES ($1, $2, $3, $4, 0, 0)
                 ON CONFLICT (conversation_id, user_id) DO NOTHING",
            )
            .bind(conv.id)
            .bind(member_id)
            .bind(conv.created_at)
            .bind(role)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(Conversation {
            id: conv.id,
            kind: ConversationKind::Group,
            direct_key: None,
            name: Some(name.to_string()),
            creator_id: Some(creator_id),
            share_history_with_new_members: conv.share_history_with_new_members,
            current_e2ee_epoch: 0,
            members,
            last_seq: conv.last_seq,
            created_at: conv.created_at,
        })
    }

    /// Adds a user to a group conversation under a row lock, verifying that `actor_id`
    /// is currently a member and the group owner, and enforcing `MAX_GROUP_MEMBERS`,
    /// also returning `Some((visible_from_seq, min_e2ee_epoch))` when `target_user_id`
    /// was newly inserted (or `None` if already a member).
    pub async fn add_conversation_member_with_visibility(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
    ) -> StorageResult<Option<(Conversation, Option<(i64, i32)>)>> {
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = member_rows.into_iter().map(|r| r.get("user_id")).collect();
        members.sort();

        if !members.contains(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let kind_str: String = row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;
        if kind != ConversationKind::Group {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "cannot add members to a direct conversation".into(),
            ));
        }

        let creator_id: Option<Uuid> = row.get("creator_id");
        if creator_id != Some(actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "only the group owner can add members".into(),
            ));
        }

        let share_history: bool = row.get("share_history_with_new_members");
        let current_e2ee_epoch: i32 = row.get("current_e2ee_epoch");
        let last_seq: i64 = row.get("last_seq");
        let mut added_visibility = None;

        if !members.contains(&target_user_id) {
            if members.len() >= MAX_GROUP_MEMBERS {
                tx.rollback().await?;
                return Err(StorageError::InvalidInput(format!(
                    "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
                )));
            }
            let visible_from_seq = if share_history { 0 } else { last_seq };
            let min_e2ee_epoch = if share_history {
                1
            } else {
                current_e2ee_epoch.saturating_add(1).max(1)
            };
            sqlx::query(
                "INSERT INTO conversation_members
                    (conversation_id, user_id, joined_at, role, last_read_seq, visible_from_seq, min_e2ee_epoch)
                 VALUES ($1, $2, $3, 'member', $4, $5, $6)
                 ON CONFLICT (conversation_id, user_id) DO NOTHING",
            )
            .bind(conversation_id)
            .bind(target_user_id)
            .bind(utc_now_micros())
            .bind(visible_from_seq)
            .bind(visible_from_seq)
            .bind(min_e2ee_epoch)
            .execute(&mut *tx)
            .await?;
            members.push(target_user_id);
            members.sort();
            added_visibility = Some((visible_from_seq, min_e2ee_epoch));
        }

        tx.commit().await?;

        Ok(Some((
            Conversation {
                id: row.get("id"),
                kind,
                direct_key: row.get("direct_key"),
                name: row.get("name"),
                creator_id,
                share_history_with_new_members: share_history,
                current_e2ee_epoch,
                members,
                last_seq,
                created_at: row.get("created_at"),
            },
            added_visibility,
        )))
    }

    /// Removes a member from a group conversation under a row lock, verifying that
    /// `actor_id` is currently a member and either leaving themselves or the current
    /// owner (`creator_id`). Also purges any E2EE key envelopes addressed to the
    /// departing member's devices in this conversation so re-joining later with
    /// `share_history_with_new_members = false` cannot read pre-rejoin epochs.
    pub async fn remove_conversation_member(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
    ) -> StorageResult<Option<crate::storage::MemberRemovalResult>> {
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let existing_member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let existing_members: Vec<Uuid> = existing_member_rows
            .into_iter()
            .map(|r| r.get("user_id"))
            .collect();

        if !existing_members.contains(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let kind_str: String = row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;
        if kind != ConversationKind::Group {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "cannot remove members from a direct conversation".into(),
            ));
        }

        let mut creator_id: Option<Uuid> = row.get("creator_id");
        if actor_id != target_user_id && creator_id != Some(actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "only the group owner can remove other members".into(),
            ));
        }

        if !existing_members.contains(&target_user_id) {
            tx.rollback().await?;
            return Err(StorageError::NotFound(
                "user is not a member of this conversation".into(),
            ));
        }

        let deleted = sqlx::query(
            "DELETE FROM conversation_members
             WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(conversation_id)
        .bind(target_user_id)
        .execute(&mut *tx)
        .await?;

        if deleted.rows_affected() == 0 {
            tx.rollback().await?;
            return Err(StorageError::NotFound(
                "user is not a member of this conversation".into(),
            ));
        }

        let purged_rows = sqlx::query(
            "WITH locked AS MATERIALIZED (
                 SELECT conversation_id, epoch, target_device_id
                 FROM conversation_key_envelopes
                 WHERE conversation_id = $1
                   AND target_device_id IN (
                       SELECT device_id FROM user_devices WHERE user_id = $2
                   )
                 ORDER BY conversation_id ASC, epoch ASC, target_device_id ASC
                 FOR UPDATE
             )
             DELETE FROM conversation_key_envelopes e
             USING locked l
             WHERE e.conversation_id = l.conversation_id
               AND e.epoch = l.epoch
               AND e.target_device_id = l.target_device_id
             RETURNING e.epoch, e.target_device_id",
        )
        .bind(conversation_id)
        .bind(target_user_id)
        .fetch_all(&mut *tx)
        .await?;
        let purged_envelopes: Vec<(i32, Uuid)> = purged_rows
            .into_iter()
            .map(|r| (r.get("epoch"), r.get("target_device_id")))
            .collect();

        let member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = member_rows.into_iter().map(|r| r.get("user_id")).collect();
        members.sort();

        if members.is_empty() {
            if creator_id.is_some() {
                sqlx::query("UPDATE conversations SET creator_id = NULL WHERE id = $1")
                    .bind(conversation_id)
                    .execute(&mut *tx)
                    .await?;
                creator_id = None;
            }
        } else if creator_id == Some(target_user_id)
            && let Some(&new_owner) = members.first()
        {
            sqlx::query("UPDATE conversations SET creator_id = $2 WHERE id = $1")
                .bind(conversation_id)
                .bind(new_owner)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE conversation_members
                 SET role = 'owner'
                 WHERE conversation_id = $1 AND user_id = $2",
            )
            .bind(conversation_id)
            .bind(new_owner)
            .execute(&mut *tx)
            .await?;
            creator_id = Some(new_owner);
        }

        tx.commit().await?;

        Ok(Some(crate::storage::MemberRemovalResult {
            conversation: Conversation {
                id: row.get("id"),
                kind,
                direct_key: row.get("direct_key"),
                name: row.get("name"),
                creator_id,
                share_history_with_new_members: row.get("share_history_with_new_members"),
                current_e2ee_epoch: row.get("current_e2ee_epoch"),
                members,
                last_seq: row.get("last_seq"),
                created_at: row.get("created_at"),
            },
            purged_envelopes,
        }))
    }

    /// Updates a group conversation's `name` and/or `share_history_with_new_members`
    /// under a row lock, verifying that `actor_id` is currently a member and the group owner.
    pub async fn update_conversation(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        new_name: Option<&str>,
        share_history_with_new_members: Option<bool>,
    ) -> StorageResult<Option<Conversation>> {
        if new_name.is_none() && share_history_with_new_members.is_none() {
            return Err(StorageError::InvalidInput(
                "at least one field must be provided to update a conversation".into(),
            ));
        }

        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = member_rows.into_iter().map(|r| r.get("user_id")).collect();
        members.sort();

        if !members.contains(&actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let kind_str: String = row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;
        if kind != ConversationKind::Group {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "cannot update a direct conversation".into(),
            ));
        }

        let creator_id: Option<Uuid> = row.get("creator_id");
        if creator_id != Some(actor_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "only the group owner can update this conversation".into(),
            ));
        }

        let existing_name: Option<String> = row.get("name");
        let existing_share: bool = row.get("share_history_with_new_members");
        let updated_name = new_name.map(str::to_string).or(existing_name);
        let updated_share = share_history_with_new_members.unwrap_or(existing_share);

        sqlx::query(
            "UPDATE conversations
             SET name = $2, share_history_with_new_members = $3
             WHERE id = $1",
        )
        .bind(conversation_id)
        .bind(&updated_name)
        .bind(updated_share)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(Some(Conversation {
            id: row.get("id"),
            kind,
            direct_key: row.get("direct_key"),
            name: updated_name,
            creator_id,
            share_history_with_new_members: updated_share,
            current_e2ee_epoch: row.get("current_e2ee_epoch"),
            members,
            last_seq: row.get("last_seq"),
            created_at: row.get("created_at"),
        }))
    }

    pub async fn get_conversation(&self, id: Uuid) -> StorageResult<Option<Conversation>> {
        let row = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let members = self.load_members(id).await?;
        let kind_str: String = row.get("kind");
        let kind = ConversationKind::try_from(kind_str.as_str())
            .map_err(StorageError::InvalidInput)?;

        Ok(Some(Conversation {
            id: row.get("id"),
            kind,
            direct_key: row.get("direct_key"),
            name: row.get("name"),
            creator_id: row.get("creator_id"),
            share_history_with_new_members: row.get("share_history_with_new_members"),
            current_e2ee_epoch: row.get("current_e2ee_epoch"),
            members,
            last_seq: row.get("last_seq"),
            created_at: row.get("created_at"),
        }))
    }

    pub async fn list_all_conversations(&self) -> StorageResult<Vec<Conversation>> {
        let rows = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        self.rows_to_conversations(rows).await
    }

    /// Persists a new message inside a `FOR UPDATE` conversation transaction, verifying
    /// that `sender_id` is currently a member of the conversation and returning both the
    /// committed [`Message`] and the authoritative post-lock sorted member list.
    pub async fn create_message(&self, new_msg: &NewMessage) -> StorageResult<(Message, Vec<Uuid>)> {
        let mut tx = self.pool.begin().await?;

        let conv_row = sqlx::query(
            "SELECT id, current_e2ee_epoch FROM conversations WHERE id = $1 FOR UPDATE",
        )
        .bind(new_msg.conversation_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(conv_row) = conv_row else {
            tx.rollback().await?;
            return Err(StorageError::NotFound(format!(
                "conversation '{}' not found",
                new_msg.conversation_id
            )));
        };
        let current_e2ee_epoch: i32 = conv_row.get("current_e2ee_epoch");

        let member_rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(new_msg.conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut members: Vec<Uuid> = member_rows.into_iter().map(|r| r.get("user_id")).collect();
        members.sort();

        if !members.contains(&new_msg.sender_id) {
            tx.rollback().await?;
            return Err(StorageError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        if current_e2ee_epoch > 0
            && !crate::models::is_e2ee_message_content_type(&new_msg.content_type)
        {
            tx.rollback().await?;
            return Err(StorageError::E2eeRequired(
                "this conversation has end-to-end encryption enabled; plaintext messages are not permitted".into(),
            ));
        }
        if current_e2ee_epoch == 0
            && crate::models::is_e2ee_message_content_type(&new_msg.content_type)
        {
            tx.rollback().await?;
            return Err(StorageError::InvalidInput(
                "cannot send an encrypted message before an E2EE epoch has been created for this conversation".into(),
            ));
        }

        let attachment_meta = if let Some(att_id) = new_msg.attachment_id {
            let row = sqlx::query(
                "SELECT id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, created_at
                 FROM attachments
                 WHERE id = $1",
            )
            .bind(att_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                tx.rollback().await?;
                return Err(StorageError::NotFound(format!(
                    "attachment '{att_id}' not found"
                )));
            };
            let meta = row_to_attachment_meta(&row);
            if current_e2ee_epoch > 0 && meta.content_type != "application/octet-stream" {
                tx.rollback().await?;
                return Err(StorageError::E2eeRequired(
                    "this conversation has end-to-end encryption enabled; plaintext image attachments are not permitted".into(),
                ));
            }
            Some(meta)
        } else {
            None
        };

        let seq_row = sqlx::query(
            "UPDATE conversations
             SET last_seq = last_seq + 1
             WHERE id = $1
             RETURNING last_seq",
        )
        .bind(new_msg.conversation_id)
        .fetch_one(&mut *tx)
        .await?;

        let seq: i64 = seq_row.get("last_seq");

        sqlx::query(
            "INSERT INTO messages (
                id, conversation_id, seq, sender_id, recipient_id, content_type, body, attachment_id, created_at, delivered_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)",
        )
        .bind(new_msg.id)
        .bind(new_msg.conversation_id)
        .bind(seq)
        .bind(new_msg.sender_id)
        .bind(new_msg.recipient_id)
        .bind(&new_msg.content_type)
        .bind(&new_msg.body)
        .bind(new_msg.attachment_id)
        .bind(new_msg.created_at)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok((
            Message {
                id: new_msg.id,
                conversation_id: new_msg.conversation_id,
                seq,
                sender_id: new_msg.sender_id,
                recipient_id: new_msg.recipient_id,
                content_type: new_msg.content_type.clone(),
                body: new_msg.body.clone(),
                attachment: attachment_meta,
                created_at: new_msg.created_at,
                delivered_at: None,
            },
            members,
        ))
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        let row = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM messages m
             LEFT JOIN attachments a ON a.id = m.attachment_id
             WHERE m.id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(row_to_message))
    }

    /// Lists messages in `conversation_id` with `seq > MAX(after_seq, member.visible_from_seq)`
    /// for `viewer_id`, ordered ascending by `seq`.
    pub async fn list_messages_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let rows = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM conversation_members cm
             INNER JOIN messages m
                 ON m.conversation_id = cm.conversation_id
                AND m.seq > GREATEST($3, cm.visible_from_seq)
             LEFT JOIN attachments a ON a.id = m.attachment_id
             WHERE cm.conversation_id = $1
               AND cm.user_id = $2
             ORDER BY m.seq ASC
             LIMIT $4",
        )
        .bind(conversation_id)
        .bind(viewer_id)
        .bind(after_seq)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_message).collect())
    }

    /// Returns up to `limit` of the newest messages with `member.visible_from_seq < seq < before_seq`
    /// for `viewer_id`, ordered ascending by `seq`.
    pub async fn list_messages_before_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let rows = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM (
                SELECT msg.id, msg.conversation_id, msg.seq, msg.sender_id, msg.recipient_id,
                       msg.content_type, msg.body, msg.attachment_id, msg.created_at, msg.delivered_at
                FROM conversation_members cm
                INNER JOIN messages msg
                    ON msg.conversation_id = cm.conversation_id
                   AND msg.seq > cm.visible_from_seq
                   AND msg.seq < $3
                WHERE cm.conversation_id = $1
                  AND cm.user_id = $2
                ORDER BY msg.seq DESC
                LIMIT $4
             ) m
             LEFT JOIN attachments a ON a.id = m.attachment_id
             ORDER BY m.seq ASC",
        )
        .bind(conversation_id)
        .bind(viewer_id)
        .bind(before_seq)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_message).collect())
    }

    pub async fn list_all_messages(&self) -> StorageResult<Vec<Message>> {
        let rows = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM messages m
             LEFT JOIN attachments a ON a.id = m.attachment_id
             ORDER BY m.conversation_id ASC, m.seq ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_message).collect())
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        let rows = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM messages m
             LEFT JOIN attachments a ON a.id = m.attachment_id
             WHERE m.recipient_id = $1 AND m.delivered_at IS NULL
             ORDER BY m.created_at ASC, m.seq ASC, m.id ASC",
        )
        .bind(recipient_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_message).collect())
    }

    /// Idempotently marks a message delivered.
    ///
    /// Returns `None` if the message does not exist. `newly_delivered` is `true` only
    /// for the single call that actually transitions `delivered_at` from `NULL`; the
    /// conditional `UPDATE ... WHERE delivered_at IS NULL` re-checks the predicate
    /// after acquiring the row lock, so concurrent callers can never both observe
    /// `newly_delivered = true`.
    pub async fn mark_message_delivered(
        &self,
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Option<DeliveryUpdate>> {
        let updated = sqlx::query(
            "WITH updated AS (
                UPDATE messages
                SET delivered_at = $2
                WHERE id = $1 AND delivered_at IS NULL
                RETURNING id, conversation_id, seq, sender_id, recipient_id, content_type, body, attachment_id, created_at, delivered_at
             )
             SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM updated m
             LEFT JOIN attachments a ON a.id = m.attachment_id",
        )
        .bind(message_id)
        .bind(delivered_at)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = updated {
            return Ok(Some(DeliveryUpdate {
                message: row_to_message(row),
                newly_delivered: true,
            }));
        }

        Ok(self.get_message(message_id).await?.map(|message| DeliveryUpdate {
            message,
            newly_delivered: false,
        }))
    }

    /// Lists all conversations for `user_id` enriched with the user's `last_read_seq`,
    /// server-computed `unread_count` (excluding messages sent by `user_id`), and the
    /// latest message preview, ordered by newest activity first.
    ///
    /// Executes inside a single `REPEATABLE READ READ ONLY` transaction so
    /// conversations, members, unread counts, and latest messages reflect one
    /// consistent snapshot.
    pub async fn list_user_conversation_summaries(
        &self,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;

        let rows = sqlx::query(
            "SELECT c.id, c.kind, c.direct_key, c.name, c.creator_id, c.share_history_with_new_members,
                    c.current_e2ee_epoch, c.last_seq, c.created_at, cm.last_read_seq, cm.visible_from_seq
             FROM conversations c
             INNER JOIN conversation_members cm ON cm.conversation_id = c.id
             WHERE cm.user_id = $1
             ORDER BY c.created_at ASC, c.id ASC",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let read_seq_by_conv: HashMap<Uuid, i64> = rows
            .iter()
            .map(|r| (r.get::<Uuid, _>("id"), r.get::<i64, _>("last_read_seq")))
            .collect();
        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();

        let member_rows = sqlx::query(
            "SELECT conversation_id, user_id FROM conversation_members
             WHERE conversation_id = ANY($1)
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;

        let mut members_by_conv: HashMap<Uuid, Vec<Uuid>> = HashMap::with_capacity(ids.len());
        for r in member_rows {
            members_by_conv
                .entry(r.get("conversation_id"))
                .or_default()
                .push(r.get("user_id"));
        }

        let mut conversations = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.get("id");
            let kind_str: String = row.get("kind");
            let kind = ConversationKind::try_from(kind_str.as_str())
                .map_err(StorageError::InvalidInput)?;
            let mut members = members_by_conv.remove(&id).unwrap_or_default();
            members.sort();
            conversations.push(Conversation {
                id,
                kind,
                direct_key: row.get("direct_key"),
                name: row.get("name"),
                creator_id: row.get("creator_id"),
                share_history_with_new_members: row.get("share_history_with_new_members"),
                current_e2ee_epoch: row.get("current_e2ee_epoch"),
                members,
                last_seq: row.get("last_seq"),
                created_at: row.get("created_at"),
            });
        }

        let unread_rows = sqlx::query(
            "SELECT cm.conversation_id, COUNT(*)::BIGINT AS unread_count
             FROM conversation_members cm
             INNER JOIN messages m
                 ON m.conversation_id = cm.conversation_id
                AND m.seq > GREATEST(cm.last_read_seq, cm.visible_from_seq)
                AND m.sender_id <> $2
             WHERE cm.conversation_id = ANY($1)
               AND cm.user_id = $2
             GROUP BY cm.conversation_id",
        )
        .bind(&ids)
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut unread_by_conv: HashMap<Uuid, i64> = HashMap::with_capacity(unread_rows.len());
        for row in unread_rows {
            unread_by_conv.insert(row.get("conversation_id"), row.get("unread_count"));
        }

        // Index-backed LATERAL lookup fetches at most 1 row per conversation, strictly
        // respecting each member's pre-join visibility cutoff (`seq > visible_from_seq`).
        let last_msg_rows = sqlx::query(
            "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                    m.content_type, m.body, m.created_at, m.delivered_at,
                    a.id AS att_id, a.conversation_id AS att_conversation_id,
                    a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                    a.filename AS att_filename, a.byte_size AS att_byte_size,
                    a.sha256 AS att_sha256, a.created_at AS att_created_at
             FROM conversation_members cm
             JOIN LATERAL (
                 SELECT id, conversation_id, seq, sender_id, recipient_id,
                        content_type, body, attachment_id, created_at, delivered_at
                 FROM messages
                 WHERE conversation_id = cm.conversation_id
                   AND seq > cm.visible_from_seq
                 ORDER BY seq DESC
                 LIMIT 1
             ) m ON TRUE
             LEFT JOIN attachments a ON a.id = m.attachment_id
             WHERE cm.conversation_id = ANY($1)
               AND cm.user_id = $2",
        )
        .bind(&ids)
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let mut last_msg_by_conv: HashMap<Uuid, Message> =
            HashMap::with_capacity(last_msg_rows.len());
        for row in last_msg_rows {
            let msg = row_to_message(row);
            last_msg_by_conv.insert(msg.conversation_id, msg);
        }

        let mut summaries: Vec<ConversationSummary> = conversations
            .into_iter()
            .map(|conversation| {
                let id = conversation.id;
                let last_read_seq = read_seq_by_conv.get(&id).copied().unwrap_or(0);
                let unread_count = unread_by_conv.remove(&id).unwrap_or(0);
                let last_message = last_msg_by_conv.remove(&id);
                ConversationSummary {
                    conversation,
                    last_read_seq,
                    unread_count,
                    last_message,
                }
            })
            .collect();

        summaries.sort_by(|a, b| {
            let a_ts = a
                .last_message
                .as_ref()
                .map(|m| m.created_at)
                .unwrap_or(a.conversation.created_at);
            let b_ts = b
                .last_message
                .as_ref()
                .map(|m| m.created_at)
                .unwrap_or(b.conversation.created_at);
            b_ts.cmp(&a_ts).then(a.conversation.id.cmp(&b.conversation.id))
        });

        Ok(summaries)
    }

    /// Monotonically advances `user_id`'s read cursor in `conversation_id`, clamped to
    /// `conversation.last_seq`. Returns `None` if `user_id` is not a member.
    pub async fn mark_conversation_read(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
        seq: i64,
    ) -> StorageResult<Option<ReadCursorUpdate>> {
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT cm.last_read_seq, c.last_seq
             FROM conversation_members cm
             INNER JOIN conversations c ON c.id = cm.conversation_id
             WHERE cm.conversation_id = $1 AND cm.user_id = $2
             FOR UPDATE OF cm",
        )
        .bind(conversation_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let old_seq: i64 = row.get("last_read_seq");
        let max_seq: i64 = row.get("last_seq");
        let target = seq.clamp(0, max_seq.max(0));
        let new_seq = old_seq.max(target);
        let advanced = new_seq > old_seq;

        if advanced {
            sqlx::query(
                "UPDATE conversation_members
                 SET last_read_seq = $3
                 WHERE conversation_id = $1 AND user_id = $2",
            )
            .bind(conversation_id)
            .bind(user_id)
            .bind(new_seq)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(Some(ReadCursorUpdate {
            cursor: ReadCursor {
                conversation_id,
                user_id,
                last_read_seq: new_seq,
            },
            advanced,
        }))
    }

    pub async fn list_all_read_cursors(&self) -> StorageResult<Vec<ReadCursor>> {
        let rows = sqlx::query(
            "SELECT conversation_id, user_id, last_read_seq
             FROM conversation_members
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_read_cursor).collect())
    }

    pub async fn list_all_read_cursors_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<ReadCursor>> {
        let rows = sqlx::query(
            "SELECT conversation_id, user_id, last_read_seq
             FROM conversation_members
             WHERE last_read_seq > 0
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows.into_iter().map(row_to_read_cursor).collect())
    }

    pub async fn get_member_visible_from_seq(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let row = sqlx::query(
            "SELECT visible_from_seq
             FROM conversation_members
             WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(conversation_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| r.get("visible_from_seq")))
    }

    pub async fn list_all_member_visibilities(&self) -> StorageResult<Vec<MemberVisibility>> {
        let rows = sqlx::query(
            "SELECT conversation_id, user_id, visible_from_seq, min_e2ee_epoch
             FROM conversation_members
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_member_visibility).collect())
    }

    pub async fn list_all_member_visibilities_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<MemberVisibility>> {
        let rows = sqlx::query(
            "SELECT conversation_id, user_id, visible_from_seq, min_e2ee_epoch
             FROM conversation_members
             WHERE visible_from_seq > 0 OR min_e2ee_epoch > 1
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows.into_iter().map(row_to_member_visibility).collect())
    }

    /// Returns the highest message sequence number in `conversation_id` that references
    /// `attachment_id`, or `None` if no message in the conversation references it yet.
    pub async fn get_attachment_max_message_seq(
        &self,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let row = sqlx::query(
            "SELECT MAX(seq) AS max_seq
             FROM messages
             WHERE conversation_id = $1 AND attachment_id = $2",
        )
        .bind(conversation_id)
        .bind(attachment_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(row.get("max_seq"))
    }

    /// Converts conversation rows into `Conversation`s, loading all members with a
    /// single batched `ANY($1)` query instead of one query per conversation (N+1).
    async fn rows_to_conversations(
        &self,
        rows: Vec<sqlx::postgres::PgRow>,
    ) -> StorageResult<Vec<Conversation>> {
        Self::rows_to_conversations_with_exec(&self.pool, rows).await
    }

    async fn rows_to_conversations_with_exec<'e, E>(
        exec: E,
        rows: Vec<sqlx::postgres::PgRow>,
    ) -> StorageResult<Vec<Conversation>>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let member_rows = sqlx::query(
            "SELECT conversation_id, user_id FROM conversation_members
             WHERE conversation_id = ANY($1)
             ORDER BY conversation_id ASC, user_id ASC",
        )
        .bind(&ids)
        .fetch_all(exec)
        .await?;

        let mut members_by_conv: HashMap<Uuid, Vec<Uuid>> = HashMap::with_capacity(ids.len());
        for r in member_rows {
            members_by_conv
                .entry(r.get("conversation_id"))
                .or_default()
                .push(r.get("user_id"));
        }

        let mut conversations = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.get("id");
            let kind_str: String = row.get("kind");
            let kind = ConversationKind::try_from(kind_str.as_str())
                .map_err(StorageError::InvalidInput)?;
            let mut members = members_by_conv.remove(&id).unwrap_or_default();
            members.sort();
            conversations.push(Conversation {
                id,
                kind,
                direct_key: row.get("direct_key"),
                name: row.get("name"),
                creator_id: row.get("creator_id"),
                share_history_with_new_members: row.get("share_history_with_new_members"),
                current_e2ee_epoch: row.get("current_e2ee_epoch"),
                members,
                last_seq: row.get("last_seq"),
                created_at: row.get("created_at"),
            });
        }
        Ok(conversations)
    }

    /// Starts a `REPEATABLE READ READ ONLY` transaction so multi-table exports
    /// (such as startup backfill) observe a single consistent snapshot.
    pub async fn begin_repeatable_read_tx(
        &self,
    ) -> StorageResult<sqlx::Transaction<'_, sqlx::Postgres>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    pub async fn list_user_credentials_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<UserCredentials>> {
        let rows = sqlx::query(
            "SELECT id, username, password_hash, created_at FROM users ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows.into_iter().map(row_to_user_credentials).collect())
    }

    pub async fn list_sessions_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<Session>> {
        let rows = sqlx::query(
            "SELECT id, token, user_id, user_agent, created_at, last_seen_at, expires_at
             FROM sessions
             ORDER BY created_at ASC, token ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows.into_iter().map(row_to_session).collect())
    }

    pub async fn list_all_conversations_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<Conversation>> {
        let rows = sqlx::query(
            "SELECT id, kind, direct_key, name, creator_id, share_history_with_new_members, current_e2ee_epoch, last_seq, created_at
             FROM conversations
             ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Self::rows_to_conversations_with_exec(&mut **tx, rows).await
    }

    /// Inserts an attachment into PostgreSQL, optionally enforcing a global total
    /// `byte_size` quota (`max_total_bytes > 0`) serialized with a transaction-scoped
    /// advisory lock so concurrent uploads cannot race past the configured cap.
    pub async fn create_attachment_with_quota(
        &self,
        att: &Attachment,
        max_total_bytes: u64,
    ) -> StorageResult<AttachmentMeta> {
        if max_total_bytes > 0 {
            let mut tx = self.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(ATTACHMENT_QUOTA_ADVISORY_LOCK_KEY)
                .execute(&mut *tx)
                .await?;

            let row = sqlx::query(
                "SELECT COALESCE(SUM(byte_size), 0)::BIGINT AS total_bytes FROM attachments",
            )
            .fetch_one(&mut *tx)
            .await?;
            let current_bytes: i64 = row.get("total_bytes");
            let current_u128 = u128::try_from(current_bytes.max(0)).unwrap_or(0);
            let incoming_u128 = u128::try_from(att.meta.byte_size.max(0)).unwrap_or(u128::MAX);
            let limit_u128 = u128::from(max_total_bytes);
            if current_u128.saturating_add(incoming_u128) > limit_u128 {
                tx.rollback().await?;
                return Err(StorageError::InsufficientStorage(format!(
                    "server attachment storage quota exceeded ({max_total_bytes} bytes limit)"
                )));
            }

            Self::insert_attachment_with_exec(&mut *tx, att).await?;
            tx.commit().await?;
            return Ok(att.meta.clone());
        }

        Self::insert_attachment_with_exec(&self.pool, att).await?;
        Ok(att.meta.clone())
    }

    async fn insert_attachment_with_exec<'e, E>(exec: E, att: &Attachment) -> StorageResult<()>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query(
            "INSERT INTO attachments (
                id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, data, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(att.meta.id)
        .bind(att.meta.conversation_id)
        .bind(att.meta.uploader_id)
        .bind(&att.meta.content_type)
        .bind(&att.meta.filename)
        .bind(att.meta.byte_size)
        .bind(&att.meta.sha256)
        .bind(&att.data)
        .bind(att.meta.created_at)
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn get_attachment(&self, id: Uuid) -> StorageResult<Option<Attachment>> {
        let row = sqlx::query(
            "SELECT id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, data, created_at
             FROM attachments
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| Attachment {
            meta: row_to_attachment_meta(&r),
            data: r.get("data"),
        }))
    }

    pub async fn get_attachment_meta(&self, id: Uuid) -> StorageResult<Option<AttachmentMeta>> {
        let row = sqlx::query(
            "SELECT id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, created_at
             FROM attachments
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| row_to_attachment_meta(&r)))
    }

    pub async fn list_all_attachment_metas(&self) -> StorageResult<Vec<AttachmentMeta>> {
        let rows = sqlx::query(
            "SELECT id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, created_at
             FROM attachments
             ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_attachment_meta).collect())
    }

    pub async fn list_all_attachment_ids_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> StorageResult<Vec<Uuid>> {
        let rows = sqlx::query(
            "SELECT id FROM attachments ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows.into_iter().map(|r| r.get("id")).collect())
    }

    pub async fn get_attachment_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
    ) -> StorageResult<Option<Attachment>> {
        let row = sqlx::query(
            "SELECT id, conversation_id, uploader_id, content_type, filename, byte_size, sha256, data, created_at
             FROM attachments
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;

        Ok(row.map(|r| Attachment {
            meta: row_to_attachment_meta(&r),
            data: r.get("data"),
        }))
    }

    pub async fn list_messages_batch_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        after: Option<(Uuid, i64)>,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = match after {
            None => {
                sqlx::query(
                    "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                            m.content_type, m.body, m.created_at, m.delivered_at,
                            a.id AS att_id, a.conversation_id AS att_conversation_id,
                            a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                            a.filename AS att_filename, a.byte_size AS att_byte_size,
                            a.sha256 AS att_sha256, a.created_at AS att_created_at
                     FROM messages m
                     LEFT JOIN attachments a ON a.id = m.attachment_id
                     ORDER BY m.conversation_id ASC, m.seq ASC
                     LIMIT $1",
                )
                .bind(limit_i64)
                .fetch_all(&mut **tx)
                .await?
            }
            Some((after_conv, after_seq)) => {
                sqlx::query(
                    "SELECT m.id, m.conversation_id, m.seq, m.sender_id, m.recipient_id,
                            m.content_type, m.body, m.created_at, m.delivered_at,
                            a.id AS att_id, a.conversation_id AS att_conversation_id,
                            a.uploader_id AS att_uploader_id, a.content_type AS att_content_type,
                            a.filename AS att_filename, a.byte_size AS att_byte_size,
                            a.sha256 AS att_sha256, a.created_at AS att_created_at
                     FROM messages m
                     LEFT JOIN attachments a ON a.id = m.attachment_id
                     WHERE (m.conversation_id, m.seq) > ($1, $2)
                     ORDER BY m.conversation_id ASC, m.seq ASC
                     LIMIT $3",
                )
                .bind(after_conv)
                .bind(after_seq)
                .bind(limit_i64)
                .fetch_all(&mut **tx)
                .await?
            }
        };

        Ok(rows.into_iter().map(row_to_message).collect())
    }

    /// Lists up to `limit` messages `(id, conversation_id, body)` whose stored body does not
    /// start with `active_prefix` (e.g. `enc:v2:<active_kid>:`), skipping any IDs in `exclude_ids`.
    pub async fn list_messages_needing_reencrypt(
        &self,
        active_prefix: &str,
        exclude_ids: &[Uuid],
        limit: usize,
    ) -> StorageResult<Vec<(Uuid, Uuid, String)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, conversation_id, body
             FROM messages
             WHERE NOT starts_with(body, $1)
               AND NOT (id = ANY($2))
             ORDER BY created_at ASC, id ASC
             LIMIT $3",
        )
        .bind(active_prefix)
        .bind(exclude_ids)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| (r.get("id"), r.get("conversation_id"), r.get("body")))
            .collect())
    }

    /// Counts messages whose stored body does not start with `active_prefix`, excluding `exclude_ids`.
    pub async fn count_messages_needing_reencrypt(
        &self,
        active_prefix: &str,
        exclude_ids: &[Uuid],
    ) -> StorageResult<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS cnt
             FROM messages
             WHERE NOT starts_with(body, $1)
               AND NOT (id = ANY($2))",
        )
        .bind(active_prefix)
        .bind(exclude_ids)
        .fetch_one(&self.pool)
        .await?;
        let count: i64 = row.get("cnt");
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    }

    /// Atomically replaces a message's stored `body` only if it still equals `expected_old_body`.
    pub async fn update_message_body_if_matches(
        &self,
        message_id: Uuid,
        expected_old_body: &str,
        new_body: &str,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE messages
             SET body = $2
             WHERE id = $1 AND body = $3",
        )
        .bind(message_id)
        .bind(new_body)
        .bind(expected_old_body)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Lists up to `limit` attachment IDs whose stored binary payload does not start with
    /// `active_prefix` (e.g. `MENC\x02<kid_len><active_kid>`), skipping any IDs in `exclude_ids`.
    pub async fn list_attachment_ids_needing_reencrypt(
        &self,
        active_prefix: &[u8],
        exclude_ids: &[Uuid],
        limit: usize,
    ) -> StorageResult<Vec<Uuid>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let prefix_len = i32::try_from(active_prefix.len())
            .map_err(|_| StorageError::InvalidInput("attachment prefix too long".into()))?;
        let rows = sqlx::query(
            "SELECT id
             FROM attachments
             WHERE (octet_length(data) < $2 OR substring(data FROM 1 FOR $2) <> $1)
               AND NOT (id = ANY($3))
             ORDER BY created_at ASC, id ASC
             LIMIT $4",
        )
        .bind(active_prefix)
        .bind(prefix_len)
        .bind(exclude_ids)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|r| r.get("id")).collect())
    }

    /// Counts attachments whose stored payload does not start with `active_prefix`, excluding `exclude_ids`.
    pub async fn count_attachments_needing_reencrypt(
        &self,
        active_prefix: &[u8],
        exclude_ids: &[Uuid],
    ) -> StorageResult<u64> {
        let prefix_len = i32::try_from(active_prefix.len())
            .map_err(|_| StorageError::InvalidInput("attachment prefix too long".into()))?;
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS cnt
             FROM attachments
             WHERE (octet_length(data) < $2 OR substring(data FROM 1 FOR $2) <> $1)
               AND NOT (id = ANY($3))",
        )
        .bind(active_prefix)
        .bind(prefix_len)
        .bind(exclude_ids)
        .fetch_one(&self.pool)
        .await?;
        let count: i64 = row.get("cnt");
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    }

    /// Atomically replaces an attachment's stored `data` only if `sha256(data)` still equals
    /// `expected_old_sha256` (32-byte raw SHA-256 digest), avoiding double-transmitting large
    /// blobs over the PostgreSQL connection.
    pub async fn update_attachment_data_if_sha256_matches(
        &self,
        attachment_id: Uuid,
        expected_old_sha256: &[u8; 32],
        new_data: &[u8],
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE attachments
             SET data = $2
             WHERE id = $1 AND sha256(data) = $3",
        )
        .bind(attachment_id)
        .bind(new_data)
        .bind(expected_old_sha256.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Lists `(id, body)` for messages whose stored body starts with `raw:v1:enc:` or
    /// `raw:v1:raw:` so migration `0008_escape_pre_v2_plaintext_prefixes.sql` can be mirrored
    /// idempotently into `db-engine` once.
    pub async fn list_escaped_prefix_messages_for_v8(&self) -> StorageResult<Vec<(Uuid, String)>> {
        let rows = sqlx::query(
            "SELECT id, body
             FROM messages
             WHERE starts_with(body, 'raw:v1:enc:') OR starts_with(body, 'raw:v1:raw:')
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get("id"), r.get("body")))
            .collect())
    }

    async fn load_members(&self, conversation_id: Uuid) -> StorageResult<Vec<Uuid>> {
        let rows = sqlx::query(
            "SELECT user_id FROM conversation_members
             WHERE conversation_id = $1
             ORDER BY user_id ASC",
        )
        .bind(conversation_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|r| r.get("user_id")).collect())
    }
}

fn row_to_user(r: sqlx::postgres::PgRow) -> User {
    User {
        id: r.get("id"),
        username: r.get("username"),
        created_at: r.get("created_at"),
    }
}

fn row_to_user_credentials(r: sqlx::postgres::PgRow) -> UserCredentials {
    UserCredentials {
        user: User {
            id: r.get("id"),
            username: r.get("username"),
            created_at: r.get("created_at"),
        },
        password_hash: r.get("password_hash"),
    }
}

fn row_to_session(r: sqlx::postgres::PgRow) -> Session {
    Session {
        id: r.get("id"),
        token: r.get("token"),
        user_id: r.get("user_id"),
        user_agent: r.get("user_agent"),
        created_at: r.get("created_at"),
        last_seen_at: r.get("last_seen_at"),
        expires_at: r.get("expires_at"),
    }
}

fn row_to_read_cursor(r: sqlx::postgres::PgRow) -> ReadCursor {
    ReadCursor {
        conversation_id: r.get("conversation_id"),
        user_id: r.get("user_id"),
        last_read_seq: r.get("last_read_seq"),
    }
}

fn row_to_member_visibility(r: sqlx::postgres::PgRow) -> MemberVisibility {
    MemberVisibility {
        conversation_id: r.get("conversation_id"),
        user_id: r.get("user_id"),
        visible_from_seq: r.get("visible_from_seq"),
        min_e2ee_epoch: r.get("min_e2ee_epoch"),
    }
}

fn row_to_attachment_meta(r: &sqlx::postgres::PgRow) -> AttachmentMeta {
    AttachmentMeta {
        id: r.get("id"),
        conversation_id: r.get("conversation_id"),
        uploader_id: r.get("uploader_id"),
        content_type: r.get("content_type"),
        filename: r.get("filename"),
        byte_size: r.get("byte_size"),
        sha256: r.get("sha256"),
        created_at: r.get("created_at"),
    }
}

fn row_to_message(r: sqlx::postgres::PgRow) -> Message {
    let att_id: Option<Uuid> = r.get("att_id");
    let attachment = att_id.map(|id| AttachmentMeta {
        id,
        conversation_id: r.get("att_conversation_id"),
        uploader_id: r.get("att_uploader_id"),
        content_type: r.get("att_content_type"),
        filename: r.get("att_filename"),
        byte_size: r.get("att_byte_size"),
        sha256: r.get("att_sha256"),
        created_at: r.get("att_created_at"),
    });
    Message {
        id: r.get("id"),
        conversation_id: r.get("conversation_id"),
        seq: r.get("seq"),
        sender_id: r.get("sender_id"),
        recipient_id: r.get("recipient_id"),
        content_type: r.get("content_type"),
        body: r.get("body"),
        attachment,
        created_at: r.get("created_at"),
        delivered_at: r.get("delivered_at"),
    }
}
