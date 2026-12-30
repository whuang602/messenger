use crate::models::utc_now_micros;
use crate::storage::custom_db::MirrorWrite;
use crate::storage::postgres::PostgresStore;
use crate::storage::{MirrorMode, StorageResult};

use super::MirroredStore;

/// Summary of rows mirrored from PostgreSQL into an empty `db-engine` file on startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackfillSummary {
    pub skipped: bool,
    pub users: usize,
    pub sessions: usize,
    pub conversations: usize,
    pub messages: usize,
    pub read_cursors: usize,
    pub attachments: usize,
}

impl BackfillSummary {
    fn skipped() -> Self {
        Self {
            skipped: true,
            users: 0,
            sessions: 0,
            conversations: 0,
            messages: 0,
            read_cursors: 0,
            attachments: 0,
        }
    }
}


impl MirroredStore {
    pub async fn migrate(&self) -> StorageResult<()> {
        self.postgres.migrate().await?;
        let now = utc_now_micros();
        let idle_days = self
            .session_idle_ttl_days
            .min(crate::config::MAX_SESSION_IDLE_TTL_DAYS);
        let idle_cutoff = if idle_days > 0 {
            now.checked_sub(time::Duration::days(idle_days as i64))
        } else {
            None
        };
        let pg_deleted_tokens = self
            .postgres
            .delete_expired_sessions(now, idle_cutoff)
            .await?;
        let pg_deleted = pg_deleted_tokens.len();
        if self.mode.mirrors_writes() {
            let purged = self.custom_db.purge_sessions_for_migration_v4().await?;
            if purged > 0 {
                tracing::info!(
                    purged,
                    "purged legacy sessions from custom db for auth v4 migration"
                );
            }
            if !self.custom_db.is_session_v7_migrated().await? {
                let pg_live_sessions = self.postgres.list_sessions().await?;
                let synced_v7 = self
                    .custom_db
                    .sync_sessions_for_migration_v7(pg_live_sessions)
                    .await?;
                if synced_v7 > 0 {
                    tracing::info!(
                        synced_v7,
                        "synced sessions into custom db for session management v7 migration"
                    );
                }
            }
            if !self.custom_db.is_body_v8_migrated().await? {
                let pg_escaped_bodies = self.postgres.list_escaped_prefix_messages_for_v8().await?;
                let synced_v8 = self
                    .custom_db
                    .sync_escaped_bodies_for_migration_v8(pg_escaped_bodies)
                    .await?;
                if synced_v8 > 0 {
                    tracing::info!(
                        synced_v8,
                        "synced escaped plaintext message prefixes into custom db for v8 migration"
                    );
                }
            }
            if !pg_deleted_tokens.is_empty() {
                self.custom_db
                    .write(MirrorWrite::DeleteSessions(pg_deleted_tokens))
                    .await?;
                tracing::info!(
                    deleted = pg_deleted,
                    "cleaned up expired sessions on startup"
                );
            }
        } else if pg_deleted > 0 {
            tracing::info!(
                postgres_deleted = pg_deleted,
                "cleaned up expired sessions on startup"
            );
        }
        Ok(())
    }

    pub async fn ping_postgres(&self) -> StorageResult<()> {
        self.postgres.ping().await
    }

    /// Populates an empty (or interrupted-backfill) `db-engine` file from PostgreSQL
    /// on startup using a single `REPEATABLE READ READ ONLY` snapshot.
    ///
    /// Useful after replacing or rebuilding a local `db-engine` file (for example,
    /// during on-disk format upgrades or on ephemeral storage) while keeping
    /// PostgreSQL as the source of truth.
    pub async fn backfill_custom_db_if_empty(&self) -> StorageResult<BackfillSummary> {
        const MESSAGE_BATCH_SIZE: usize = 1000;

        if self.mode == MirrorMode::Disabled {
            return Ok(BackfillSummary::skipped());
        }

        let backfill_state = self.custom_db.get_backfill_state().await?;
        match backfill_state.as_deref() {
            Some("complete") => return Ok(BackfillSummary::skipped()),
            Some("in_progress") => {
                tracing::warn!("resuming interrupted startup backfill from postgres");
            }
            _ => {
                let existing_users = self.custom_db.list_users().await?;
                let existing_convs = self.custom_db.list_all_conversations().await?;
                if !existing_users.is_empty() || !existing_convs.is_empty() {
                    return Ok(BackfillSummary::skipped());
                }
            }
        }

        let mut tx = self.postgres.begin_repeatable_read_tx().await?;
        let users = PostgresStore::list_user_credentials_in_tx(&mut tx).await?;
        let sessions = PostgresStore::list_sessions_in_tx(&mut tx).await?;
        let conversations = PostgresStore::list_all_conversations_in_tx(&mut tx).await?;
        let attachment_ids = PostgresStore::list_all_attachment_ids_in_tx(&mut tx).await?;
        let read_cursors = PostgresStore::list_all_read_cursors_in_tx(&mut tx).await?;
        let member_visibilities = PostgresStore::list_all_member_visibilities_in_tx(&mut tx).await?;
        let first_msg_batch =
            PostgresStore::list_messages_batch_in_tx(&mut tx, None, MESSAGE_BATCH_SIZE).await?;

        if users.is_empty()
            && sessions.is_empty()
            && conversations.is_empty()
            && attachment_ids.is_empty()
            && first_msg_batch.is_empty()
            && read_cursors.is_empty()
            && member_visibilities.is_empty()
        {
            tx.commit().await?;
            return Ok(BackfillSummary {
                skipped: false,
                users: 0,
                sessions: 0,
                conversations: 0,
                messages: 0,
                read_cursors: 0,
                attachments: 0,
            });
        }

        self.custom_db.set_backfill_state("in_progress").await?;
        self.custom_db.flush().await?;

        for creds in &users {
            self.custom_db.put_user_credentials(creds.clone()).await?;
        }
        for session in &sessions {
            self.custom_db.put_session(session.clone()).await?;
        }
        for conv in &conversations {
            self.custom_db.put_conversation(conv.clone()).await?;
        }
        // Apply per-member visibility cutoffs before messages so per-member unread
        // sequence indexes never accumulate pre-join messages.
        for vis in &member_visibilities {
            self.custom_db.put_member_visibility(vis.clone()).await?;
        }

        let mut attachments_count = 0usize;
        for att_id in &attachment_ids {
            if let Some(att) = PostgresStore::get_attachment_in_tx(&mut tx, *att_id).await? {
                self.custom_db.put_attachment(att).await?;
                attachments_count += 1;
            }
        }

        let mut messages_count = 0usize;
        let mut batch = first_msg_batch;
        while !batch.is_empty() {
            let last_cursor = batch.last().map(|m| (m.conversation_id, m.seq));
            let batch_len = batch.len();
            for msg in batch {
                self.custom_db.put_message(msg).await?;
                messages_count += 1;
            }
            if batch_len < MESSAGE_BATCH_SIZE {
                break;
            }
            batch = PostgresStore::list_messages_batch_in_tx(
                &mut tx,
                last_cursor,
                MESSAGE_BATCH_SIZE,
            )
            .await?;
        }

        // Apply read cursors after messages so per-member unread sequence indexes
        // in db-engine are pruned to match PostgreSQL.
        for cursor in &read_cursors {
            self.custom_db.put_read_cursor(cursor.clone()).await?;
        }

        tx.commit().await?;
        self.custom_db.flush().await?;
        self.custom_db.set_backfill_state("complete").await?;
        self.custom_db.flush().await?;

        Ok(BackfillSummary {
            skipped: false,
            users: users.len(),
            sessions: sessions.len(),
            conversations: conversations.len(),
            messages: messages_count,
            read_cursors: read_cursors.len(),
            attachments: attachments_count,
        })
    }

}
