use std::fs::{File, OpenOptions};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use db_engine::Engine;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationSummary, MemberVisibility, Message,
    ReadCursor, Session, User, UserCredentials,
};
use crate::storage::{StorageError, StorageResult};

const USERS_INDEX_KEY: &str = "users:index";
const SESSIONS_INDEX_KEY: &str = "sessions:index";
const CONVS_INDEX_KEY: &str = "convs:index";
const ATTACHMENTS_INDEX_KEY: &str = "attachments:index";
const BACKFILL_STATE_KEY: &str = "meta:backfill_state";
const AUTH_V4_MIGRATED_KEY: &str = "meta:auth_v4_migrated";

/// Maximum number of pending operations queued for the `db-engine` worker thread.
///
/// Bounds memory and provides backpressure: once the queue is full, callers wait
/// (asynchronously, without occupying a Tokio worker or blocking-pool thread) for
/// capacity instead of piling up unbounded work.
pub const WORKER_QUEUE_CAPACITY: usize = 1024;

/// How long dropping the last `CustomDbStore` handle waits for the worker thread
/// to drain its queue and release the file lock.
const DROP_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

type Job = Box<dyn FnOnce(&mut Engine) + Send + 'static>;

/// Result of a job executed on the worker thread, plus the time the job itself
/// took on the worker (excluding queueing delay).
type Timed<R> = (StorageResult<R>, Duration);

enum Command {
    /// Run a closure against the engine. The closure sends its own reply.
    Job(Job),
    /// Reply once every previously enqueued command has been processed.
    Barrier(oneshot::Sender<()>),
    /// Process everything enqueued before this command, release the engine and
    /// the file lock, reply, and exit the worker thread.
    Shutdown(oneshot::Sender<()>),
}

struct Inner {
    /// Bounded FIFO queue into the single `db-engine` worker thread.
    tx: mpsc::Sender<Command>,
    /// Signalled by the worker thread after it has released the engine + lock.
    exited_rx: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    path: PathBuf,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Close our sender so the worker drains the remaining queue and exits, then
        // wait (bounded) for it to release the file lock. This guarantees that a
        // subsequent `CustomDbStore::open` on the same path in this process (e.g.
        // reopen-after-drop in tests) does not spuriously fail on the advisory lock.
        let (dummy_tx, _dummy_rx) = mpsc::channel(1);
        drop(std::mem::replace(&mut self.tx, dummy_tx));
        if let Ok(rx) = self.exited_rx.get_mut() {
            let _ = rx.recv_timeout(DROP_DRAIN_TIMEOUT);
        }
    }
}

/// Mirrored storage adapter built directly on `whuang602/database` (`db-engine`).
///
/// `db-engine` is a single-writer, append-only key-value engine whose operations
/// perform blocking `sync_data` disk I/O and full-file scans. To avoid starving
/// Tokio's blocking pool and to guarantee FIFO ordering of mirrored operations,
/// **all** engine access is funnelled through one dedicated OS thread that owns the
/// `Engine` exclusively and receives commands over a bounded channel, replying via
/// `oneshot` channels.
///
/// On open, the database file is created with owner-only permissions (`0600` on
/// Unix) and an exclusive, non-blocking advisory lock is taken on it, so a second
/// server process pointed at the same file fails fast instead of interleaving
/// appends and corrupting the log.
#[derive(Clone)]
pub struct CustomDbStore {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for CustomDbStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomDbStore")
            .field("path", &self.inner.path)
            .field("queue_capacity", &self.inner.tx.max_capacity())
            .field("queue_available", &self.inner.tx.capacity())
            .finish()
    }
}

/// A mirrored write operation, applied atomically (with respect to other queued
/// operations) on the `db-engine` worker thread.
#[derive(Debug, Clone)]
pub enum MirrorWrite {
    PutUser(User),
    PutUserCredentials(UserCredentials),
    PutSession(Session),
    DeleteSession(String),
    PutConversation(Conversation),
    AddConversationMember {
        conversation: Conversation,
        added_user_id: Uuid,
        visible_from_seq: i64,
    },
    PutMemberVisibility(MemberVisibility),
    RemoveConversationMember {
        conversation: Conversation,
        removed_user_id: Uuid,
    },
    PutMessage(Message),
    MarkDelivered {
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    },
    PutReadCursor(ReadCursor),
    PutAttachment(Attachment),
}

impl MirrorWrite {
    fn apply(self, engine: &mut Engine) -> StorageResult<()> {
        match self {
            MirrorWrite::PutUser(user) => ops::put_user(engine, &user),
            MirrorWrite::PutUserCredentials(creds) => ops::put_user_credentials(engine, &creds),
            MirrorWrite::PutSession(session) => ops::put_session(engine, &session),
            MirrorWrite::DeleteSession(token) => ops::delete_session(engine, &token),
            MirrorWrite::PutConversation(conv) => ops::put_conversation(engine, conv),
            MirrorWrite::AddConversationMember {
                conversation,
                added_user_id,
                visible_from_seq,
            } => ops::add_conversation_member(engine, conversation, added_user_id, visible_from_seq),
            MirrorWrite::PutMemberVisibility(vis) => ops::put_member_visibility(engine, vis),
            MirrorWrite::RemoveConversationMember {
                conversation,
                removed_user_id,
            } => ops::remove_conversation_member(engine, conversation, removed_user_id),
            MirrorWrite::PutMessage(msg) => ops::put_message(engine, msg),
            MirrorWrite::MarkDelivered {
                message_id,
                delivered_at,
            } => ops::mark_message_delivered(engine, message_id, delivered_at).map(|_| ()),
            MirrorWrite::PutReadCursor(cursor) => ops::put_read_cursor(engine, cursor),
            MirrorWrite::PutAttachment(att) => ops::put_attachment(engine, &att),
        }
    }
}

/// Handle to a mirrored write that has been submitted to the worker.
///
/// If the queue had capacity at submission time the write is **already enqueued**
/// (synchronously, so it cannot be lost to future cancellation) and FIFO-ordered
/// relative to every earlier submission. Otherwise it is enqueued when
/// [`PendingWrite::wait`] is polled (backpressure).
pub struct PendingWrite {
    state: PendingState,
}

enum PendingState {
    Enqueued(oneshot::Receiver<Timed<()>>),
    Waiting {
        tx: mpsc::Sender<Command>,
        cmd: Command,
        rx: oneshot::Receiver<Timed<()>>,
    },
    Failed(StorageError),
}

impl PendingWrite {
    /// Whether the write was enqueued immediately at submission time.
    pub fn is_enqueued(&self) -> bool {
        matches!(self.state, PendingState::Enqueued(_))
    }

    /// Ensures the write is placed into the worker's FIFO channel without
    /// waiting for the worker to apply it to disk. Returns immediately when the
    /// channel had capacity at submission time; otherwise awaits queue space so
    /// callers holding a per-conversation ordering lock preserve strict FIFO order.
    pub async fn ensure_enqueued(&mut self) {
        if matches!(self.state, PendingState::Waiting { .. }) {
            let prev = std::mem::replace(&mut self.state, PendingState::Failed(worker_gone()));
            if let PendingState::Waiting { tx, cmd, rx } = prev
                && tx.send(cmd).await.is_ok()
            {
                self.state = PendingState::Enqueued(rx);
            }
        }
    }

    /// Waits for the write to be applied, returning its result and the time it
    /// took on the worker thread.
    pub async fn wait(self) -> Timed<()> {
        match self.state {
            PendingState::Enqueued(rx) => await_reply(rx).await,
            PendingState::Waiting { tx, cmd, rx } => {
                if tx.send(cmd).await.is_err() {
                    return (Err(worker_gone()), Duration::ZERO);
                }
                await_reply(rx).await
            }
            PendingState::Failed(err) => (Err(err), Duration::ZERO),
        }
    }
}

async fn await_reply<R>(rx: oneshot::Receiver<Timed<R>>) -> Timed<R> {
    match rx.await {
        Ok(timed) => timed,
        Err(_) => (
            Err(StorageError::Join(
                "db-engine worker dropped the request (job panicked or worker exited)".into(),
            )),
            Duration::ZERO,
        ),
    }
}

fn worker_gone() -> StorageError {
    StorageError::CustomDb("db-engine worker is shut down".into())
}

impl CustomDbStore {
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StorageError::CustomDb(format!("create_dir_all failed: {e}")))?;
        }

        // Create (or open) the file ourselves first so it gets owner-only
        // permissions, then hold an exclusive advisory lock on it for the whole
        // lifetime of the worker thread.
        let lock_file = open_restricted(&path)?;
        lock_file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => StorageError::CustomDb(format!(
                "custom db file '{}' is locked by another process (is another server instance running?)",
                path.display()
            )),
            std::fs::TryLockError::Error(err) => StorageError::CustomDb(format!(
                "failed to lock custom db file '{}': {err}",
                path.display()
            )),
        })?;

        let engine = Engine::open(&path).map_err(|e| StorageError::CustomDb(e.to_string()))?;

        let (tx, rx) = mpsc::channel::<Command>(WORKER_QUEUE_CAPACITY);
        let (exited_tx, exited_rx) = std::sync::mpsc::channel::<()>();
        std::thread::Builder::new()
            .name("db-engine-worker".into())
            .spawn(move || worker_loop(engine, lock_file, rx, exited_tx))
            .map_err(|e| StorageError::CustomDb(format!("failed to spawn db-engine worker: {e}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                tx,
                exited_rx: std::sync::Mutex::new(exited_rx),
                path,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn file_size_bytes(&self) -> Option<u64> {
        std::fs::metadata(&self.inner.path).ok().map(|m| m.len())
    }

    /// Number of operations currently queued for (or running on) the worker.
    pub fn queue_depth(&self) -> usize {
        self.inner.tx.max_capacity() - self.inner.tx.capacity()
    }

    /// Runs `f` on the worker thread, returning its result and the time spent
    /// executing it on the worker (excluding queueing delay).
    pub(crate) async fn exec_timed<F, R>(&self, f: F) -> Timed<R>
    where
        F: FnOnce(&mut Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let (cmd, rx) = make_job(f);
        let permit = match self.inner.tx.reserve().await {
            Ok(permit) => permit,
            Err(_) => return (Err(worker_gone()), Duration::ZERO),
        };
        permit.send(cmd);
        await_reply(rx).await
    }

    async fn exec<F, R>(&self, f: F) -> StorageResult<R>
    where
        F: FnOnce(&mut Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        self.exec_timed(f).await.0
    }

    /// Submits a mirrored write without awaiting. If the queue has capacity the
    /// write is enqueued synchronously before this function returns, so dropping
    /// the caller's future afterwards can no longer lose it.
    pub fn submit_write(&self, write: MirrorWrite) -> PendingWrite {
        let (cmd, rx) = make_job(move |engine| write.apply(engine));
        let state = match self.inner.tx.try_send(cmd) {
            Ok(()) => PendingState::Enqueued(rx),
            Err(mpsc::error::TrySendError::Full(cmd)) => PendingState::Waiting {
                tx: self.inner.tx.clone(),
                cmd,
                rx,
            },
            Err(mpsc::error::TrySendError::Closed(_)) => PendingState::Failed(worker_gone()),
        };
        PendingWrite { state }
    }

    /// Applies a mirrored write and waits for it to complete.
    pub async fn write(&self, write: MirrorWrite) -> StorageResult<()> {
        self.submit_write(write).wait().await.0
    }

    /// Waits until every operation enqueued before this call has been applied.
    pub async fn flush(&self) -> StorageResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .tx
            .send(Command::Barrier(reply_tx))
            .await
            .map_err(|_| worker_gone())?;
        reply_rx.await.map_err(|_| worker_gone())
    }

    /// Gracefully drains all pending operations, releases the engine and the file
    /// lock, and stops the worker thread. Subsequent operations fail with a
    /// `CustomDb("... shut down")` error. Calling this more than once is harmless.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.inner.tx.send(Command::Shutdown(reply_tx)).await.is_ok() {
            let _ = reply_rx.await;
        }
    }

    pub async fn put_user(&self, user: User) -> StorageResult<()> {
        self.write(MirrorWrite::PutUser(user)).await
    }

    pub async fn put_user_credentials(&self, creds: UserCredentials) -> StorageResult<()> {
        self.write(MirrorWrite::PutUserCredentials(creds)).await
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        self.exec(move |engine| ops::get_user_by_id(engine, id)).await
    }

    pub async fn get_user_by_username(&self, username: String) -> StorageResult<Option<User>> {
        self.exec(move |engine| ops::get_user_by_username(engine, &username))
            .await
    }

    pub async fn get_user_credentials_by_username(
        &self,
        username: String,
    ) -> StorageResult<Option<UserCredentials>> {
        self.exec(move |engine| ops::get_user_credentials_by_username(engine, &username))
            .await
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        self.exec(ops::list_users).await
    }

    pub async fn list_user_credentials(&self) -> StorageResult<Vec<UserCredentials>> {
        self.exec(ops::list_user_credentials).await
    }

    pub async fn put_session(&self, session: Session) -> StorageResult<()> {
        self.write(MirrorWrite::PutSession(session)).await
    }

    pub async fn get_session(&self, token: String) -> StorageResult<Option<Session>> {
        self.exec(move |engine| ops::get_session(engine, &token)).await
    }

    pub async fn delete_session(&self, token: String) -> StorageResult<()> {
        self.write(MirrorWrite::DeleteSession(token)).await
    }

    pub async fn list_sessions(&self) -> StorageResult<Vec<Session>> {
        self.exec(ops::list_sessions).await
    }

    /// Idempotently purges all pre-v4 sessions from `db-engine` once (gated on
    /// `meta:auth_v4_migrated`) so upgraded deployments never retain raw legacy
    /// bearer tokens or drift from PostgreSQL migration `0004_auth_passwords.sql`.
    pub async fn purge_sessions_for_migration_v4(&self) -> StorageResult<usize> {
        self.exec(ops::purge_sessions_for_migration_v4).await
    }

    /// Removes all sessions whose `expires_at` is missing or at/before `now`,
    /// returning the number of session records deleted.
    pub async fn delete_expired_sessions(&self, now: OffsetDateTime) -> StorageResult<usize> {
        self.exec(move |engine| ops::delete_expired_sessions(engine, now))
            .await
    }

    /// Stores a conversation, never regressing an already-stored `last_seq`.
    pub async fn put_conversation(&self, conv: Conversation) -> StorageResult<()> {
        self.write(MirrorWrite::PutConversation(conv)).await
    }

    /// Updates a conversation after adding a member and initializes their pre-join
    /// visibility cutoff (`conv_member_visible_from`), read cursor, and unread index.
    pub async fn add_conversation_member(
        &self,
        conversation: Conversation,
        added_user_id: Uuid,
        visible_from_seq: i64,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::AddConversationMember {
            conversation,
            added_user_id,
            visible_from_seq,
        })
        .await
    }

    /// Persists a member's `visible_from_seq` cutoff (used during startup backfill).
    pub async fn put_member_visibility(&self, vis: MemberVisibility) -> StorageResult<()> {
        self.write(MirrorWrite::PutMemberVisibility(vis)).await
    }

    /// Updates a conversation after removing a member and cleans up their secondary
    /// indexes (`user_convs`, `read_cursor`, `conv_member_visible_from`, and `conv_unread_seqs`).
    pub async fn remove_conversation_member(
        &self,
        conversation: Conversation,
        removed_user_id: Uuid,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::RemoveConversationMember {
            conversation,
            removed_user_id,
        })
        .await
    }

    pub async fn get_conversation(&self, id: Uuid) -> StorageResult<Option<Conversation>> {
        self.exec(move |engine| ops::get_conversation(engine, id)).await
    }

    pub async fn list_user_conversations(&self, user_id: Uuid) -> StorageResult<Vec<Conversation>> {
        self.exec(move |engine| ops::list_user_conversations(engine, user_id))
            .await
    }

    pub async fn list_all_conversations(&self) -> StorageResult<Vec<Conversation>> {
        self.exec(ops::list_all_conversations).await
    }

    /// Stores a message, preserving an already-recorded `delivered_at`.
    pub async fn put_message(&self, msg: Message) -> StorageResult<()> {
        self.write(MirrorWrite::PutMessage(msg)).await
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        self.exec(move |engine| ops::get_message(engine, id)).await
    }

    pub async fn list_messages(
        &self,
        conversation_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.exec(move |engine| ops::list_messages(engine, conversation_id, after_seq, limit))
            .await
    }

    /// Returns up to `limit` of the newest messages with `seq < before_seq`, ordered
    /// by `seq ASC` (matching PostgreSQL ordering).
    pub async fn list_messages_before(
        &self,
        conversation_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.exec(move |engine| {
            ops::list_messages_before(engine, conversation_id, before_seq, limit)
        })
        .await
    }

    pub async fn list_messages_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.exec(move |engine| {
            ops::list_messages_for_user(engine, conversation_id, viewer_id, after_seq, limit)
        })
        .await
    }

    pub async fn list_messages_before_for_user(
        &self,
        conversation_id: Uuid,
        viewer_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.exec(move |engine| {
            ops::list_messages_before_for_user(
                engine,
                conversation_id,
                viewer_id,
                before_seq,
                limit,
            )
        })
        .await
    }

    pub async fn list_all_messages(&self) -> StorageResult<Vec<Message>> {
        self.exec(ops::list_all_messages).await
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        self.exec(move |engine| ops::list_undelivered_messages(engine, recipient_id))
            .await
    }

    /// Marks a message delivered (idempotently, keeping the first timestamp).
    ///
    /// Returns `Err(StorageError::NotFound)` if the message is missing from the
    /// custom DB, so mirrored callers record the drift as an error instead of
    /// silently succeeding. On success the result is always `Some(message)`.
    pub async fn mark_message_delivered(
        &self,
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Option<Message>> {
        self.exec(move |engine| ops::mark_message_delivered(engine, message_id, delivered_at))
            .await
            .map(Some)
    }

    pub async fn put_read_cursor(&self, cursor: ReadCursor) -> StorageResult<()> {
        self.write(MirrorWrite::PutReadCursor(cursor)).await
    }

    pub async fn get_read_cursor(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<ReadCursor>> {
        self.exec(move |engine| ops::get_read_cursor(engine, conversation_id, user_id))
            .await
    }

    pub async fn list_all_read_cursors(&self) -> StorageResult<Vec<ReadCursor>> {
        self.exec(ops::list_all_read_cursors).await
    }

    pub async fn get_member_visible_from_seq(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.exec(move |engine| ops::get_member_visible_from_seq(engine, conversation_id, user_id))
            .await
    }

    pub async fn list_all_member_visibilities(&self) -> StorageResult<Vec<MemberVisibility>> {
        self.exec(ops::list_all_member_visibilities).await
    }

    pub async fn get_attachment_max_message_seq(
        &self,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.exec(move |engine| {
            ops::get_attachment_max_message_seq(engine, conversation_id, attachment_id)
        })
        .await
    }

    pub async fn list_user_conversation_summaries(
        &self,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        self.exec(move |engine| ops::list_user_conversation_summaries(engine, user_id))
            .await
    }

    pub async fn put_attachment(&self, att: Attachment) -> StorageResult<()> {
        self.write(MirrorWrite::PutAttachment(att)).await
    }

    pub async fn get_attachment(&self, id: Uuid) -> StorageResult<Option<Attachment>> {
        self.exec(move |engine| ops::get_attachment(engine, id))
            .await
    }

    pub async fn get_attachment_meta(&self, id: Uuid) -> StorageResult<Option<AttachmentMeta>> {
        self.exec(move |engine| ops::get_attachment_meta(engine, id))
            .await
    }

    pub async fn list_all_attachment_metas(&self) -> StorageResult<Vec<AttachmentMeta>> {
        self.exec(ops::list_all_attachment_metas).await
    }

    // ---- Secondary-index audit helpers (used by `MirroredStore::run_full_audit`) ----

    /// Resolves each username through the raw `user_by_name:{username}` index,
    /// returning the indexed user ID (if any) in the same order as `usernames`.
    pub async fn verify_user_by_name(
        &self,
        usernames: Vec<String>,
    ) -> StorageResult<Vec<Option<Uuid>>> {
        self.exec(move |engine| {
            usernames
                .iter()
                .map(|name| get_uuid(engine, &user_by_name_key(name)))
                .collect()
        })
        .await
    }

    /// Returns the raw `user_convs:{user_id}` index for each user, in order.
    pub async fn list_user_convs_index(
        &self,
        user_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<Vec<Uuid>>> {
        self.exec(move |engine| {
            user_ids
                .iter()
                .map(|&id| Ok(get_json(engine, &user_convs_key(id))?.unwrap_or_default()))
                .collect()
        })
        .await
    }

    /// Returns the raw `user_undelivered:{user_id}` index for each user, in order.
    pub async fn list_undelivered_index(
        &self,
        user_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<Vec<Uuid>>> {
        self.exec(move |engine| {
            user_ids
                .iter()
                .map(|&id| Ok(get_json(engine, &user_undelivered_key(id))?.unwrap_or_default()))
                .collect()
        })
        .await
    }

    pub async fn get_backfill_state(&self) -> StorageResult<Option<String>> {
        self.exec(|engine| match engine.get(BACKFILL_STATE_KEY.as_bytes()) {
            Ok(Some(bytes)) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|e| StorageError::CustomDb(format!("invalid utf-8 backfill state: {e}"))),
            Ok(None) => Ok(None),
            Err(e) => Err(StorageError::CustomDb(e.to_string())),
        })
        .await
    }

    pub async fn set_backfill_state(&self, state: &'static str) -> StorageResult<()> {
        self.exec(move |engine| {
            engine
                .set(BACKFILL_STATE_KEY.as_bytes(), state.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))
        })
        .await
    }

    /// Directly deletes a raw key — used by integration tests to simulate
    /// drift/corruption and verify the mirrored validator catches discrepancies.
    /// Not part of the supported API.
    #[doc(hidden)]
    pub async fn debug_delete_raw_key(&self, key: String) -> StorageResult<()> {
        self.exec(move |engine| {
            engine
                .delete(key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))
        })
        .await
    }

    /// Directly reads a raw key — used by storage tests to verify internal index entries.
    /// Not part of the supported API.
    #[doc(hidden)]
    pub async fn debug_get_raw_key(&self, key: String) -> StorageResult<Option<Vec<u8>>> {
        self.exec(move |engine| {
            engine
                .get(key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))
        })
        .await
    }
}

fn make_job<F, R>(f: F) -> (Command, oneshot::Receiver<Timed<R>>)
where
    F: FnOnce(&mut Engine) -> StorageResult<R> + Send + 'static,
    R: Send + 'static,
{
    let (reply_tx, reply_rx) = oneshot::channel();
    let job: Job = Box::new(move |engine: &mut Engine| {
        let started = Instant::now();
        let result = f(engine);
        let _ = reply_tx.send((result, started.elapsed()));
    });
    (Command::Job(job), reply_rx)
}

fn worker_loop(
    mut engine: Engine,
    lock_file: File,
    mut rx: mpsc::Receiver<Command>,
    exited_tx: std::sync::mpsc::Sender<()>,
) {
    let mut shutdown_reply = None;
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            Command::Job(job) => {
                // A panicking job drops its reply sender (surfacing as a Join error
                // to the caller) but must not take the whole mirror down.
                if std::panic::catch_unwind(AssertUnwindSafe(|| job(&mut engine))).is_err() {
                    tracing::error!("db-engine job panicked; worker continues");
                }
            }
            Command::Barrier(reply) => {
                let _ = reply.send(());
            }
            Command::Shutdown(reply) => {
                shutdown_reply = Some(reply);
                break;
            }
        }
    }

    // Stop accepting new work; anything still queued after a Shutdown is dropped
    // (its callers observe a "worker dropped the request" error).
    rx.close();
    drop(engine);
    let _ = lock_file.unlock();
    drop(lock_file);

    if let Some(reply) = shutdown_reply {
        let _ = reply.send(());
    }
    let _ = exited_tx.send(());
}

/// Opens (creating if needed) the database file with owner-only permissions.
fn open_restricted(path: &Path) -> StorageResult<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|e| {
        StorageError::CustomDb(format!("failed to open custom db file '{}': {e}", path.display()))
    })?;

    // `mode` only applies on creation; tighten permissions on pre-existing files too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(|e| {
            StorageError::CustomDb(format!("failed to stat custom db file: {e}"))
        })?;
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    StorageError::CustomDb(format!(
                        "failed to restrict custom db file permissions: {e}"
                    ))
                })?;
        }
    }
    Ok(file)
}

/// Synchronous domain operations executed exclusively on the worker thread.
pub(crate) mod ops {
    use super::*;

    pub(crate) fn put_user(engine: &mut Engine, user: &User) -> StorageResult<()> {
        put_json(engine, &user_key(user.id), user)?;
        set_bytes(
            engine,
            &user_by_name_key(&user.username),
            user.id.to_string().as_bytes(),
        )?;
        append_unique(engine, USERS_INDEX_KEY, user.id)
    }

    pub(crate) fn put_user_credentials(
        engine: &mut Engine,
        creds: &UserCredentials,
    ) -> StorageResult<()> {
        put_json(engine, &user_key(creds.user.id), creds)?;
        set_bytes(
            engine,
            &user_by_name_key(&creds.user.username),
            creds.user.id.to_string().as_bytes(),
        )?;
        append_unique(engine, USERS_INDEX_KEY, creds.user.id)
    }

    pub(crate) fn get_user_by_id(engine: &mut Engine, id: Uuid) -> StorageResult<Option<User>> {
        get_json(engine, &user_key(id))
    }

    pub(crate) fn get_user_by_username(
        engine: &mut Engine,
        username: &str,
    ) -> StorageResult<Option<User>> {
        let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
            return Ok(None);
        };
        get_json(engine, &user_key(id))
    }

    pub(crate) fn get_user_credentials_by_username(
        engine: &mut Engine,
        username: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
            return Ok(None);
        };
        get_json(engine, &user_key(id))
    }

    pub(crate) fn list_users(engine: &mut Engine) -> StorageResult<Vec<User>> {
        let ids: Vec<Uuid> = get_json(engine, USERS_INDEX_KEY)?.unwrap_or_default();
        let mut users = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(user) = get_json::<User>(engine, &user_key(id))? {
                users.push(user);
            }
        }
        users.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(users)
    }

    pub(crate) fn list_user_credentials(
        engine: &mut Engine,
    ) -> StorageResult<Vec<UserCredentials>> {
        let ids: Vec<Uuid> = get_json(engine, USERS_INDEX_KEY)?.unwrap_or_default();
        let mut users = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(creds) = get_json::<UserCredentials>(engine, &user_key(id))? {
                users.push(creds);
            }
        }
        users.sort_by(|a, b| {
            a.user
                .created_at
                .cmp(&b.user.created_at)
                .then(a.user.id.cmp(&b.user.id))
        });
        Ok(users)
    }

    pub(crate) fn put_session(engine: &mut Engine, session: &Session) -> StorageResult<()> {
        put_json(engine, &session_key(&session.token), session)?;
        append_unique(engine, SESSIONS_INDEX_KEY, session.token.clone())
    }

    pub(crate) fn get_session(engine: &mut Engine, token: &str) -> StorageResult<Option<Session>> {
        get_json(engine, &session_key(token))
    }

    pub(crate) fn delete_session(engine: &mut Engine, token: &str) -> StorageResult<()> {
        engine
            .delete(session_key(token).as_bytes())
            .map_err(|e| StorageError::CustomDb(e.to_string()))?;
        remove_item(engine, SESSIONS_INDEX_KEY, &token.to_string())
    }

    pub(crate) fn list_sessions(engine: &mut Engine) -> StorageResult<Vec<Session>> {
        let tokens: Vec<String> = get_json(engine, SESSIONS_INDEX_KEY)?.unwrap_or_default();
        let mut sessions = Vec::with_capacity(tokens.len());
        for token in tokens {
            if let Some(session) = get_json::<Session>(engine, &session_key(&token))? {
                sessions.push(session);
            }
        }
        sessions.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.token.cmp(&b.token)));
        Ok(sessions)
    }

    pub(crate) fn purge_sessions_for_migration_v4(engine: &mut Engine) -> StorageResult<usize> {
        if get_bytes(engine, AUTH_V4_MIGRATED_KEY)?.is_some() {
            return Ok(0);
        }
        let tokens: Vec<String> = get_json(engine, SESSIONS_INDEX_KEY)?.unwrap_or_default();
        let purged = tokens.len();
        for token in &tokens {
            engine
                .delete(session_key(token).as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
        }
        put_json(engine, SESSIONS_INDEX_KEY, &Vec::<String>::new())?;
        set_bytes(engine, AUTH_V4_MIGRATED_KEY, b"1")?;
        Ok(purged)
    }

    pub(crate) fn delete_expired_sessions(
        engine: &mut Engine,
        now: OffsetDateTime,
    ) -> StorageResult<usize> {
        let tokens: Vec<String> = get_json(engine, SESSIONS_INDEX_KEY)?.unwrap_or_default();
        if tokens.is_empty() {
            return Ok(0);
        }
        let mut retained = Vec::with_capacity(tokens.len());
        let mut removed = 0usize;
        let mut index_changed = false;
        for token in tokens {
            match get_json::<Session>(engine, &session_key(&token))? {
                Some(session) if session.expires_at.is_none_or(|exp| exp <= now) => {
                    engine
                        .delete(session_key(&token).as_bytes())
                        .map_err(|e| StorageError::CustomDb(e.to_string()))?;
                    removed += 1;
                    index_changed = true;
                }
                Some(_) => retained.push(token),
                None => {
                    index_changed = true;
                }
            }
        }
        if index_changed {
            put_json(engine, SESSIONS_INDEX_KEY, &retained)?;
        }
        Ok(removed)
    }

    pub(crate) fn put_conversation(engine: &mut Engine, mut conv: Conversation) -> StorageResult<()> {
        conv.members.sort();
        // Never regress `last_seq`: an idempotent re-put of a conversation (e.g.
        // get-or-create racing with message writes) may carry a stale value.
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
            if existing == conv {
                // Nothing changed; skip the append (and its sync_data) entirely,
                // but still make sure the secondary indexes are present.
                return index_conversation(engine, &conv);
            }
        }
        put_json(engine, &conv_key(conv.id), &conv)?;
        index_conversation(engine, &conv)
    }

    pub(crate) fn add_conversation_member(
        engine: &mut Engine,
        mut conv: Conversation,
        added_user_id: Uuid,
        visible_from_seq: i64,
    ) -> StorageResult<()> {
        conv.members.sort();
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
        }
        put_json(engine, &conv_key(conv.id), &conv)?;
        put_json(
            engine,
            &conv_member_visible_from_key(conv.id, added_user_id),
            &visible_from_seq,
        )?;
        put_json(
            engine,
            &read_cursor_key(conv.id, added_user_id),
            &ReadCursor {
                conversation_id: conv.id,
                user_id: added_user_id,
                last_read_seq: visible_from_seq,
            },
        )?;
        let mut unread_seqs = Vec::new();
        let start_seq = visible_from_seq.max(0).saturating_add(1);
        for seq in start_seq..=conv.last_seq {
            if let Some(msg) = message_at_seq(engine, conv.id, seq)?
                && msg.sender_id != added_user_id
            {
                unread_seqs.push(seq);
            }
        }
        put_json(
            engine,
            &conv_unread_seqs_key(conv.id, added_user_id),
            &unread_seqs,
        )?;
        index_conversation(engine, &conv)
    }

    pub(crate) fn put_member_visibility(
        engine: &mut Engine,
        vis: MemberVisibility,
    ) -> StorageResult<()> {
        put_json(
            engine,
            &conv_member_visible_from_key(vis.conversation_id, vis.user_id),
            &vis.visible_from_seq,
        )?;
        let unread_key = conv_unread_seqs_key(vis.conversation_id, vis.user_id);
        if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)? {
            let before = seqs.len();
            seqs.retain(|&s| s > vis.visible_from_seq);
            if seqs.len() != before {
                put_json(engine, &unread_key, &seqs)?;
            }
        }
        Ok(())
    }

    pub(crate) fn remove_conversation_member(
        engine: &mut Engine,
        mut conv: Conversation,
        removed_user_id: Uuid,
    ) -> StorageResult<()> {
        conv.members.sort();
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
        }
        put_json(engine, &conv_key(conv.id), &conv)?;
        index_conversation(engine, &conv)?;
        remove_item(engine, &user_convs_key(removed_user_id), &conv.id)?;
        let rc_key = read_cursor_key(conv.id, removed_user_id);
        if get_bytes(engine, &rc_key)?.is_some() {
            engine
                .delete(rc_key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
        }
        let vis_key = conv_member_visible_from_key(conv.id, removed_user_id);
        if get_bytes(engine, &vis_key)?.is_some() {
            engine
                .delete(vis_key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
        }
        let unread_key = conv_unread_seqs_key(conv.id, removed_user_id);
        if get_bytes(engine, &unread_key)?.is_some() {
            engine
                .delete(unread_key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
        }
        Ok(())
    }

    fn index_conversation(engine: &mut Engine, conv: &Conversation) -> StorageResult<()> {
        if let Some(ref direct_key) = conv.direct_key {
            let key = conv_direct_key(direct_key);
            if get_uuid(engine, &key)? != Some(conv.id) {
                set_bytes(engine, &key, conv.id.to_string().as_bytes())?;
            }
        }
        append_unique(engine, CONVS_INDEX_KEY, conv.id)?;
        for &member_id in &conv.members {
            append_unique(engine, &user_convs_key(member_id), conv.id)?;
            let unread_key = conv_unread_seqs_key(conv.id, member_id);
            if get_bytes(engine, &unread_key)?.is_none() {
                let last_read_seq =
                    get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, member_id))?
                        .map(|c| c.last_read_seq)
                        .unwrap_or(0);
                let visible_from_seq =
                    get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, member_id))?
                        .unwrap_or(0);
                let mut unread_seqs = Vec::new();
                let start_seq = last_read_seq.max(visible_from_seq).max(0).saturating_add(1);
                for seq in start_seq..=conv.last_seq {
                    if let Some(msg) = message_at_seq(engine, conv.id, seq)?
                        && msg.sender_id != member_id
                    {
                        unread_seqs.push(seq);
                    }
                }
                put_json(engine, &unread_key, &unread_seqs)?;
            }
        }
        Ok(())
    }

    pub(crate) fn get_conversation(
        engine: &mut Engine,
        id: Uuid,
    ) -> StorageResult<Option<Conversation>> {
        get_json(engine, &conv_key(id))
    }

    pub(crate) fn list_user_conversations(
        engine: &mut Engine,
        user_id: Uuid,
    ) -> StorageResult<Vec<Conversation>> {
        let conv_ids: Vec<Uuid> = get_json(engine, &user_convs_key(user_id))?.unwrap_or_default();
        load_conversations(engine, conv_ids)
    }

    pub(crate) fn list_all_conversations(engine: &mut Engine) -> StorageResult<Vec<Conversation>> {
        let conv_ids: Vec<Uuid> = get_json(engine, CONVS_INDEX_KEY)?.unwrap_or_default();
        load_conversations(engine, conv_ids)
    }

    fn load_conversations(
        engine: &mut Engine,
        conv_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<Conversation>> {
        let mut convs = Vec::with_capacity(conv_ids.len());
        for conv_id in conv_ids {
            if let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? {
                convs.push(conv);
            }
        }
        convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(convs)
    }

    pub(crate) fn put_message(engine: &mut Engine, mut msg: Message) -> StorageResult<()> {
        // Preserve an already-recorded delivery: a late/retried put of the original
        // (undelivered) message must not resurrect it in the undelivered queue.
        if let Some(existing) = get_json::<Message>(engine, &msg_key(msg.id))?
            && existing.delivered_at.is_some()
        {
            msg.delivered_at = existing.delivered_at;
        }

        put_json(engine, &msg_key(msg.id), &msg)?;
        set_bytes(
            engine,
            &conv_msg_key(msg.conversation_id, msg.seq),
            msg.id.to_string().as_bytes(),
        )?;

        if let Some(ref att) = msg.attachment {
            let max_seq_key = att_msg_max_seq_key(msg.conversation_id, att.id);
            let cur_max = get_json::<i64>(engine, &max_seq_key)?;
            if cur_max.is_none_or(|cur| msg.seq > cur) {
                put_json(engine, &max_seq_key, &msg.seq)?;
            }
        }

        let conv = get_json::<Conversation>(engine, &conv_key(msg.conversation_id))?;
        if let Some(mut conv_val) = conv.clone()
            && msg.seq > conv_val.last_seq
        {
            conv_val.last_seq = msg.seq;
            put_json(engine, &conv_key(conv_val.id), &conv_val)?;
        }

        // Maintain O(1) latest-message summary pointer for this conversation.
        let latest_key = conv_latest_msg_key(msg.conversation_id);
        let should_update_latest = match get_json::<Message>(engine, &latest_key)? {
            Some(cur) => msg.seq > cur.seq || (msg.seq == cur.seq && cur != msg),
            None => true,
        };
        if should_update_latest {
            put_json(engine, &latest_key, &msg)?;
        }

        // Maintain O(1) per-member unread sequence list for non-sender members.
        let recipients: Vec<Uuid> = match conv {
            Some(c) => c
                .members
                .into_iter()
                .filter(|&member_id| member_id != msg.sender_id)
                .collect(),
            None => msg
                .recipient_id
                .into_iter()
                .filter(|&r| r != msg.sender_id)
                .collect(),
        };
        for member_id in recipients {
            let last_read_seq =
                get_json::<ReadCursor>(engine, &read_cursor_key(msg.conversation_id, member_id))?
                    .map(|c| c.last_read_seq)
                    .unwrap_or(0);
            let visible_from_seq = get_json::<i64>(
                engine,
                &conv_member_visible_from_key(msg.conversation_id, member_id),
            )?
            .unwrap_or(0);
            if msg.seq > last_read_seq.max(visible_from_seq) {
                let unread_key = conv_unread_seqs_key(msg.conversation_id, member_id);
                let mut seqs: Vec<i64> = get_json(engine, &unread_key)?.unwrap_or_default();
                if let Err(pos) = seqs.binary_search(&msg.seq) {
                    seqs.insert(pos, msg.seq);
                    put_json(engine, &unread_key, &seqs)?;
                }
            }
        }

        if let Some(recipient_id) = msg.recipient_id
            && msg.delivered_at.is_none()
        {
            append_unique(engine, &user_undelivered_key(recipient_id), msg.id)?;
        }

        Ok(())
    }

    pub(crate) fn get_message(engine: &mut Engine, id: Uuid) -> StorageResult<Option<Message>> {
        get_json(engine, &msg_key(id))
    }

    fn message_at_seq(
        engine: &mut Engine,
        conversation_id: Uuid,
        seq: i64,
    ) -> StorageResult<Option<Message>> {
        let Some(msg_id) = get_uuid(engine, &conv_msg_key(conversation_id, seq))? else {
            return Ok(None);
        };
        get_json::<Message>(engine, &msg_key(msg_id))
    }

    pub(crate) fn list_messages(
        engine: &mut Engine,
        conversation_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(Vec::new());
        };
        let start_seq = after_seq.max(0).saturating_add(1);
        let mut messages = Vec::new();
        for seq in start_seq..=conv.last_seq {
            if messages.len() >= limit {
                break;
            }
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
        }
        Ok(messages)
    }

    pub(crate) fn list_messages_before(
        engine: &mut Engine,
        conversation_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(Vec::new());
        };
        let end_seq = before_seq.saturating_sub(1).min(conv.last_seq);
        let mut messages = Vec::new();
        let mut seq = end_seq;
        while seq >= 1 && messages.len() < limit {
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
            seq -= 1;
        }
        messages.reverse();
        Ok(messages)
    }

    pub(crate) fn list_messages_for_user(
        engine: &mut Engine,
        conversation_id: Uuid,
        viewer_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(Vec::new());
        };
        if !conv.has_member(viewer_id) {
            return Ok(Vec::new());
        }
        let visible_from_seq =
            get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
                .unwrap_or(0);
        let start_seq = after_seq.max(visible_from_seq).max(0).saturating_add(1);
        let mut messages = Vec::new();
        for seq in start_seq..=conv.last_seq {
            if messages.len() >= limit {
                break;
            }
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
        }
        Ok(messages)
    }

    pub(crate) fn list_messages_before_for_user(
        engine: &mut Engine,
        conversation_id: Uuid,
        viewer_id: Uuid,
        before_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(Vec::new());
        };
        if !conv.has_member(viewer_id) {
            return Ok(Vec::new());
        }
        let min_visible =
            get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, viewer_id))?
                .unwrap_or(0)
                .max(0);
        let end_seq = before_seq.saturating_sub(1).min(conv.last_seq);
        let mut messages = Vec::new();
        let mut seq = end_seq;
        while seq > min_visible && messages.len() < limit {
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)? {
                messages.push(msg);
            }
            seq -= 1;
        }
        messages.reverse();
        Ok(messages)
    }

    pub(crate) fn list_all_messages(engine: &mut Engine) -> StorageResult<Vec<Message>> {
        let conv_ids: Vec<Uuid> = get_json(engine, CONVS_INDEX_KEY)?.unwrap_or_default();
        let mut messages = Vec::new();
        for conv_id in conv_ids {
            let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? else {
                continue;
            };
            for seq in 1..=conv.last_seq {
                if let Some(msg) = message_at_seq(engine, conv_id, seq)? {
                    messages.push(msg);
                }
            }
        }
        messages.sort_by(|a, b| {
            a.conversation_id
                .cmp(&b.conversation_id)
                .then(a.seq.cmp(&b.seq))
        });
        Ok(messages)
    }

    pub(crate) fn list_undelivered_messages(
        engine: &mut Engine,
        recipient_id: Uuid,
    ) -> StorageResult<Vec<Message>> {
        let msg_ids: Vec<Uuid> =
            get_json(engine, &user_undelivered_key(recipient_id))?.unwrap_or_default();
        let mut messages = Vec::with_capacity(msg_ids.len());
        for msg_id in msg_ids {
            if let Some(msg) = get_json::<Message>(engine, &msg_key(msg_id))?
                && msg.delivered_at.is_none()
            {
                messages.push(msg);
            }
        }
        messages.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.seq.cmp(&b.seq))
                .then(a.id.cmp(&b.id))
        });
        Ok(messages)
    }

    pub(crate) fn mark_message_delivered(
        engine: &mut Engine,
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Message> {
        let Some(mut msg) = get_json::<Message>(engine, &msg_key(message_id))? else {
            return Err(StorageError::NotFound(format!(
                "message '{message_id}' not found in custom db"
            )));
        };
        if msg.delivered_at.is_none() {
            msg.delivered_at = Some(delivered_at);
            put_json(engine, &msg_key(msg.id), &msg)?;
            let latest_key = conv_latest_msg_key(msg.conversation_id);
            if let Some(latest) = get_json::<Message>(engine, &latest_key)?
                && latest.id == msg.id
                && latest.delivered_at != msg.delivered_at
            {
                put_json(engine, &latest_key, &msg)?;
            }
        }
        if let Some(recipient_id) = msg.recipient_id {
            remove_item(engine, &user_undelivered_key(recipient_id), &msg.id)?;
        }
        Ok(msg)
    }

    pub(crate) fn put_read_cursor(
        engine: &mut Engine,
        mut cursor: ReadCursor,
    ) -> StorageResult<()> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(cursor.conversation_id))?
        else {
            return Ok(());
        };
        if !conv.has_member(cursor.user_id) {
            return Ok(());
        }
        let key = read_cursor_key(cursor.conversation_id, cursor.user_id);
        let unchanged = if let Some(existing) = get_json::<ReadCursor>(engine, &key)? {
            cursor.last_read_seq = existing.last_read_seq.max(cursor.last_read_seq);
            existing == cursor
        } else {
            false
        };
        if !unchanged {
            put_json(engine, &key, &cursor)?;
        }

        // Prune newly read sequence numbers from the per-member unread index.
        let visible_from_seq = get_json::<i64>(
            engine,
            &conv_member_visible_from_key(cursor.conversation_id, cursor.user_id),
        )?
        .unwrap_or(0);
        let effective_seq = cursor.last_read_seq.max(visible_from_seq);
        let unread_key = conv_unread_seqs_key(cursor.conversation_id, cursor.user_id);
        if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)? {
            let before = seqs.len();
            seqs.retain(|&s| s > effective_seq);
            if seqs.len() != before {
                put_json(engine, &unread_key, &seqs)?;
            }
        }
        Ok(())
    }

    pub(crate) fn get_read_cursor(
        engine: &mut Engine,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<ReadCursor>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(None);
        };
        if !conv.has_member(user_id) {
            return Ok(None);
        }
        let last_read_seq = get_json::<ReadCursor>(engine, &read_cursor_key(conversation_id, user_id))?
            .map(|c| c.last_read_seq)
            .unwrap_or(0);
        Ok(Some(ReadCursor {
            conversation_id,
            user_id,
            last_read_seq,
        }))
    }

    pub(crate) fn list_all_read_cursors(engine: &mut Engine) -> StorageResult<Vec<ReadCursor>> {
        let convs = list_all_conversations(engine)?;
        let mut cursors = Vec::new();
        for conv in convs {
            for member_id in conv.members {
                let last_read_seq =
                    get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, member_id))?
                        .map(|c| c.last_read_seq)
                        .unwrap_or(0);
                cursors.push(ReadCursor {
                    conversation_id: conv.id,
                    user_id: member_id,
                    last_read_seq,
                });
            }
        }
        cursors.sort_by(|a, b| {
            a.conversation_id
                .cmp(&b.conversation_id)
                .then(a.user_id.cmp(&b.user_id))
        });
        Ok(cursors)
    }

    pub(crate) fn get_member_visible_from_seq(
        engine: &mut Engine,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(None);
        };
        if !conv.has_member(user_id) {
            return Ok(None);
        }
        let visible_from_seq =
            get_json::<i64>(engine, &conv_member_visible_from_key(conversation_id, user_id))?
                .unwrap_or(0);
        Ok(Some(visible_from_seq))
    }

    pub(crate) fn list_all_member_visibilities(
        engine: &mut Engine,
    ) -> StorageResult<Vec<MemberVisibility>> {
        let convs = list_all_conversations(engine)?;
        let mut visibilities = Vec::new();
        for conv in convs {
            for member_id in conv.members {
                let visible_from_seq =
                    get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, member_id))?
                        .unwrap_or(0);
                visibilities.push(MemberVisibility {
                    conversation_id: conv.id,
                    user_id: member_id,
                    visible_from_seq,
                });
            }
        }
        visibilities.sort_by(|a, b| {
            a.conversation_id
                .cmp(&b.conversation_id)
                .then(a.user_id.cmp(&b.user_id))
        });
        Ok(visibilities)
    }

    pub(crate) fn get_attachment_max_message_seq(
        engine: &mut Engine,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        if let Some(seq) = get_json::<i64>(
            engine,
            &att_msg_max_seq_key(conversation_id, attachment_id),
        )? {
            // Sentinel `0` indicates an uploaded attachment not yet linked to any message;
            // return `Ok(None)` in O(1) without scanning the conversation.
            return Ok((seq > 0).then_some(seq));
        }
        // Backwards-compatibility fallback for pre-index DB files where the key is absent.
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(None);
        };
        let mut seq = conv.last_seq;
        while seq >= 1 {
            if let Some(msg) = message_at_seq(engine, conversation_id, seq)?
                && msg
                    .attachment
                    .as_ref()
                    .is_some_and(|a| a.id == attachment_id)
            {
                return Ok(Some(seq));
            }
            seq -= 1;
        }
        Ok(None)
    }

    pub(crate) fn list_user_conversation_summaries(
        engine: &mut Engine,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        let convs = list_user_conversations(engine, user_id)?;
        let mut summaries = Vec::with_capacity(convs.len());
        for conv in convs {
            let last_read_seq =
                get_json::<ReadCursor>(engine, &read_cursor_key(conv.id, user_id))?
                    .map(|c| c.last_read_seq)
                    .unwrap_or(0);
            let visible_from_seq =
                get_json::<i64>(engine, &conv_member_visible_from_key(conv.id, user_id))?
                    .unwrap_or(0);

            let last_message = match get_json::<Message>(engine, &conv_latest_msg_key(conv.id))? {
                Some(msg) => Some(msg),
                None if conv.last_seq > 0 => message_at_seq(engine, conv.id, conv.last_seq)?,
                None => None,
            }
            .filter(|m| m.seq > visible_from_seq);

            let effective_read_seq = last_read_seq.max(visible_from_seq);
            let unread_count = match get_json::<Vec<i64>>(
                engine,
                &conv_unread_seqs_key(conv.id, user_id),
            )? {
                Some(seqs) => seqs.iter().filter(|&&s| s > effective_read_seq).count() as i64,
                None => {
                    // Backwards-compatibility fallback for pre-index DB files.
                    let mut count = 0i64;
                    let start_seq = effective_read_seq.max(0).saturating_add(1);
                    for seq in start_seq..=conv.last_seq {
                        if let Some(msg) = message_at_seq(engine, conv.id, seq)?
                            && msg.sender_id != user_id
                        {
                            count += 1;
                        }
                    }
                    count
                }
            };

            summaries.push(ConversationSummary {
                conversation: conv,
                last_read_seq,
                unread_count,
                last_message,
            });
        }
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
    pub(crate) fn put_attachment(engine: &mut Engine, att: &Attachment) -> StorageResult<()> {
        // Store raw binary image bytes losslessly without JSON/base64 overhead,
        // paired with JSON metadata and an index entry for full parity audits.
        set_bytes(engine, &att_data_key(att.meta.id), &att.data)?;
        put_json(engine, &att_meta_key(att.meta.id), &att.meta)?;
        // Seed sentinel `0` ("uploaded, not yet linked to any message") if absent so
        // `get_attachment_max_message_seq` resolves unattached uploads in O(1) without
        // triggering the pre-index full-conversation scan. `ops::put_message` overwrites
        // `0` with the positive `msg.seq` once a message references this attachment.
        let max_seq_key = att_msg_max_seq_key(att.meta.conversation_id, att.meta.id);
        if get_json::<i64>(engine, &max_seq_key)?.is_none() {
            put_json(engine, &max_seq_key, &0i64)?;
        }
        append_unique(engine, ATTACHMENTS_INDEX_KEY, att.meta.id)
    }

    pub(crate) fn get_attachment_meta(
        engine: &mut Engine,
        id: Uuid,
    ) -> StorageResult<Option<AttachmentMeta>> {
        get_json(engine, &att_meta_key(id))
    }

    pub(crate) fn get_attachment(
        engine: &mut Engine,
        id: Uuid,
    ) -> StorageResult<Option<Attachment>> {
        let Some(meta) = get_json::<AttachmentMeta>(engine, &att_meta_key(id))? else {
            return Ok(None);
        };
        let Some(data) = get_bytes(engine, &att_data_key(id))? else {
            return Err(StorageError::CustomDb(format!(
                "attachment '{id}' metadata exists but raw bytes are missing"
            )));
        };
        Ok(Some(Attachment { meta, data }))
    }

    pub(crate) fn list_all_attachment_metas(
        engine: &mut Engine,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        let ids: Vec<Uuid> = get_json(engine, ATTACHMENTS_INDEX_KEY)?.unwrap_or_default();
        let mut metas = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(meta) = get_json::<AttachmentMeta>(engine, &att_meta_key(id))? {
                metas.push(meta);
            }
        }
        metas.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(metas)
    }
}

fn user_key(id: Uuid) -> String {
    format!("user:{id}")
}

fn user_by_name_key(username: &str) -> String {
    format!("user_by_name:{username}")
}

fn session_key(token: &str) -> String {
    format!("session:{token}")
}

fn conv_key(id: Uuid) -> String {
    format!("conv:{id}")
}

fn conv_direct_key(direct_key: &str) -> String {
    format!("conv_direct:{direct_key}")
}

fn user_convs_key(user_id: Uuid) -> String {
    format!("user_convs:{user_id}")
}

fn msg_key(id: Uuid) -> String {
    format!("msg:{id}")
}

fn conv_msg_key(conv_id: Uuid, seq: i64) -> String {
    format!("conv_msg:{conv_id}:{seq}")
}

fn conv_latest_msg_key(conv_id: Uuid) -> String {
    format!("conv_latest_msg:{conv_id}")
}

fn conv_unread_seqs_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("conv_unread_seqs:{conv_id}:{user_id}")
}

fn conv_member_visible_from_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("conv_member_visible_from:{conv_id}:{user_id}")
}

fn att_msg_max_seq_key(conv_id: Uuid, attachment_id: Uuid) -> String {
    format!("att_msg_max_seq:{conv_id}:{attachment_id}")
}

fn user_undelivered_key(user_id: Uuid) -> String {
    format!("user_undelivered:{user_id}")
}

fn read_cursor_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("read_cursor:{conv_id}:{user_id}")
}

fn att_meta_key(id: Uuid) -> String {
    format!("att_meta:{id}")
}

fn att_data_key(id: Uuid) -> String {
    format!("att_data:{id}")
}

fn set_bytes(engine: &mut Engine, key: &str, value: &[u8]) -> StorageResult<()> {
    engine
        .set(key.as_bytes(), value)
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

fn get_bytes(engine: &Engine, key: &str) -> StorageResult<Option<Vec<u8>>> {
    engine
        .get(key.as_bytes())
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

fn get_uuid(engine: &Engine, key: &str) -> StorageResult<Option<Uuid>> {
    let Some(raw) = get_bytes(engine, key)? else {
        return Ok(None);
    };
    let id_str = std::str::from_utf8(&raw)
        .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 id at '{key}': {e}")))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|e| StorageError::CustomDb(format!("invalid UUID at '{key}': {e}")))?;
    Ok(Some(id))
}

fn put_json<T: Serialize>(engine: &mut Engine, key: &str, value: &T) -> StorageResult<()> {
    let bytes = serde_json::to_vec(value)?;
    set_bytes(engine, key, &bytes)
}

fn get_json<T: DeserializeOwned>(engine: &Engine, key: &str) -> StorageResult<Option<T>> {
    let Some(bytes) = get_bytes(engine, key)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)?;
    Ok(Some(value))
}

fn append_unique<T>(engine: &mut Engine, key: &str, item: T) -> StorageResult<()>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let mut items: Vec<T> = get_json(engine, key)?.unwrap_or_default();
    if !items.contains(&item) {
        items.push(item);
        put_json(engine, key, &items)?;
    }
    Ok(())
}

fn remove_item<T>(engine: &mut Engine, key: &str, target: &T) -> StorageResult<()>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let mut items: Vec<T> = get_json(engine, key)?.unwrap_or_default();
    let orig_len = items.len();
    items.retain(|x| x != target);
    if items.len() != orig_len {
        put_json(engine, key, &items)?;
    }
    Ok(())
}
