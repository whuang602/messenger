use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use db_engine::{
    CompactionReport, Engine, Error as EngineError, OpenOptions, Stats, WriteBatch,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationSummary, MemberVisibility, Message,
    ReadCursor, Session, User, UserCredentials,
};
use crate::storage::{StorageError, StorageResult};

const BACKFILL_STATE_KEY: &str = "meta:backfill_state";
const AUTH_V4_MIGRATED_KEY: &str = "meta:auth_v4_migrated";
const SESSION_V7_MIGRATED_KEY: &str = "meta:session_v7_migrated";

/// Maximum number of pending write operations queued for the `db-engine` worker thread.
///
/// Bounds memory and provides backpressure: once the queue is full, callers wait
/// (asynchronously, without occupying a Tokio worker or blocking-pool thread) for
/// capacity instead of piling up unbounded work.
pub const WORKER_QUEUE_CAPACITY: usize = 1024;

/// How long dropping the last `CustomDbStore` handle waits for the worker thread
/// to drain its queue and release the file lock.
const DROP_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum reclaimable dead bytes before automatic online compaction can trigger (2 MiB).
const AUTO_COMPACT_MIN_DEAD_BYTES: u64 = 2 * 1024 * 1024;

/// Absolute dead-byte ceiling that triggers automatic online compaction regardless
/// of dead-to-file ratio (16 MiB).
const AUTO_COMPACT_MAX_DEAD_BYTES: u64 = 16 * 1024 * 1024;

/// Base exponential backoff after a failed automatic online compaction (30 seconds).
const AUTO_COMPACT_ERROR_BACKOFF_BASE: Duration = Duration::from_secs(30);

/// Maximum exponential backoff after repeated automatic online compaction failures (10 minutes).
const AUTO_COMPACT_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(600);

/// Cooldown after a successful automatic online compaction that did not bring dead
/// bytes below the auto-compaction threshold (60 seconds).
const AUTO_COMPACT_NON_SHRINK_COOLDOWN: Duration = Duration::from_secs(60);

type Job = Box<dyn FnOnce(&Engine) + Send + 'static>;

/// Result of an operation executed against `db-engine`, plus the time the operation
/// itself took (excluding queueing delay).
type Timed<R> = (StorageResult<R>, Duration);

/// Tracks in-flight `spawn_blocking` readers holding a cloned `Arc<Engine>` so
/// `shutdown()` and `Drop` can wait until every reader has dropped its clone and
/// the OS file lock is guaranteed released.
struct ActiveReaders {
    count: Mutex<usize>,
    zero: Condvar,
}

impl ActiveReaders {
    fn new() -> Self {
        Self {
            count: Mutex::new(0),
            zero: Condvar::new(),
        }
    }

    fn acquire(self: &Arc<Self>) -> ActiveReaderGuard {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        *count += 1;
        ActiveReaderGuard {
            readers: Arc::clone(self),
        }
    }

    fn wait_zero(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                tracing::warn!(
                    active_readers = *count,
                    "timed out waiting for in-flight db-engine readers to finish during shutdown"
                );
                break;
            };
            let (guard, wait_res) = self
                .zero
                .wait_timeout(count, remaining)
                .unwrap_or_else(|e| e.into_inner());
            count = guard;
            if wait_res.timed_out() && *count > 0 {
                tracing::warn!(
                    active_readers = *count,
                    "timed out waiting for in-flight db-engine readers to finish during shutdown"
                );
                break;
            }
        }
    }
}

struct ActiveReaderGuard {
    readers: Arc<ActiveReaders>,
}

impl Drop for ActiveReaderGuard {
    fn drop(&mut self) {
        let mut count = self.readers.count.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.readers.zero.notify_all();
        }
    }
}

enum Command {
    /// Run a write closure against the engine. The closure sends its own reply.
    Job(Job),
    /// Run an online compaction on the write worker and return its report.
    Compact(oneshot::Sender<StorageResult<CompactionReport>>),
    /// Reply once every previously enqueued command has been processed.
    Barrier(oneshot::Sender<()>),
    /// Process everything enqueued before this command, release the engine and
    /// OS file lock, reply, and exit the worker thread.
    Shutdown(oneshot::Sender<()>),
}

struct Inner {
    /// Shared thread-safe `db-engine` handle for lock-free concurrent positional reads
    /// (`pread` on Unix) and instant in-memory stats queries. Cleared to `None` when
    /// the write worker exits so the OS file lock is released immediately on `shutdown()`
    /// or `Drop` and post-shutdown calls fail cleanly.
    engine: Arc<RwLock<Option<Arc<Engine>>>>,
    /// Tracks active `spawn_blocking` readers holding an `Arc<Engine>` clone.
    active_readers: Arc<ActiveReaders>,
    /// Bounded FIFO queue into the single `db-engine` write worker thread.
    tx: mpsc::Sender<Command>,
    /// Signalled by the worker thread after it has dropped its `Arc<Engine>`,
    /// cleared `engine`, and waited for active readers to drain.
    exited_rx: Mutex<std::sync::mpsc::Receiver<()>>,
    /// Async notification that the worker has exited and released the OS file lock.
    exited_watch: watch::Receiver<bool>,
    /// Number of online compactions completed since this handle was opened.
    compactions: Arc<AtomicU64>,
    path: PathBuf,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Close our sender so the worker drains the remaining queue and exits, then
        // wait (bounded) for it to release the engine + OS file lock. This guarantees
        // that a subsequent `CustomDbStore::open` on the same path in this process
        // (e.g. reopen-after-drop in tests) does not spuriously fail on the lock.
        let deadline = Instant::now() + DROP_DRAIN_TIMEOUT;
        let (dummy_tx, _dummy_rx) = mpsc::channel(1);
        drop(std::mem::replace(&mut self.tx, dummy_tx));
        if let Ok(rx) = self.exited_rx.get_mut() {
            let _ = rx.recv_timeout(DROP_DRAIN_TIMEOUT);
        }
        {
            let mut guard = self.engine.write().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        if let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            self.active_readers.wait_zero(remaining);
        }
    }
}

/// Mirrored storage adapter built directly on `whuang602/database` (`db-engine` v0.2, Format v2).
///
/// `db-engine` v0.2 provides an in-memory `BTreeMap` index, atomic CRC-32 `WriteBatch`
/// commits, online compaction, torn-tail crash recovery, built-in OS file locking,
/// `0600` permissions, and `O_NOFOLLOW` symlink refusal:
///
/// - **Writes** (`MirrorWrite`, `Compact`, `Barrier`, `Shutdown`) are serialized in exact
///   FIFO order through one dedicated OS worker thread (`db-engine-worker`) over a bounded
///   channel, automatically triggering online compaction when dead bytes cross thresholds.
/// - **Reads** run concurrently directly against the shared `Arc<Engine>` via
///   `tokio::task::spawn_blocking` (lock-free positional `pread` I/O on Unix), never
///   queueing behind blocking `sync_data()` writes.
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
            .field("compactions", &self.compactions())
            .finish()
    }
}

/// A mirrored write operation, applied atomically in a single `WriteBatch` (and
/// serialized in FIFO order with other queued operations) on the `db-engine` worker thread.
#[derive(Clone)]
pub enum MirrorWrite {
    PutUser(User),
    PutUserCredentials(UserCredentials),
    ChangePassword {
        user_id: Uuid,
        password_hash: String,
        deleted_tokens: Vec<String>,
        new_session: Option<Session>,
    },
    PutSession(Session),
    DeleteSession(String),
    DeleteSessions(Vec<String>),
    TouchSession {
        token: String,
        last_seen_at: OffsetDateTime,
    },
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

impl std::fmt::Debug for MirrorWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MirrorWrite::PutUser(user) => f.debug_tuple("PutUser").field(user).finish(),
            MirrorWrite::PutUserCredentials(creds) => {
                f.debug_tuple("PutUserCredentials").field(creds).finish()
            }
            MirrorWrite::ChangePassword {
                user_id,
                password_hash: _,
                deleted_tokens,
                new_session,
            } => f
                .debug_struct("ChangePassword")
                .field("user_id", user_id)
                .field("password_hash", &"[REDACTED]")
                .field("deleted_tokens_count", &deleted_tokens.len())
                .field("new_session", new_session)
                .finish(),
            MirrorWrite::PutSession(session) => f.debug_tuple("PutSession").field(session).finish(),
            MirrorWrite::DeleteSession(_) => {
                f.debug_tuple("DeleteSession").field(&"[REDACTED]").finish()
            }
            MirrorWrite::DeleteSessions(tokens) => f
                .debug_struct("DeleteSessions")
                .field("count", &tokens.len())
                .finish(),
            MirrorWrite::TouchSession {
                token: _,
                last_seen_at,
            } => f
                .debug_struct("TouchSession")
                .field("token", &"[REDACTED]")
                .field("last_seen_at", last_seen_at)
                .finish(),
            MirrorWrite::PutConversation(conv) => {
                f.debug_tuple("PutConversation").field(conv).finish()
            }
            MirrorWrite::AddConversationMember {
                conversation,
                added_user_id,
                visible_from_seq,
            } => f
                .debug_struct("AddConversationMember")
                .field("conversation", conversation)
                .field("added_user_id", added_user_id)
                .field("visible_from_seq", visible_from_seq)
                .finish(),
            MirrorWrite::PutMemberVisibility(vis) => {
                f.debug_tuple("PutMemberVisibility").field(vis).finish()
            }
            MirrorWrite::RemoveConversationMember {
                conversation,
                removed_user_id,
            } => f
                .debug_struct("RemoveConversationMember")
                .field("conversation", conversation)
                .field("removed_user_id", removed_user_id)
                .finish(),
            MirrorWrite::PutMessage(msg) => f.debug_tuple("PutMessage").field(msg).finish(),
            MirrorWrite::MarkDelivered {
                message_id,
                delivered_at,
            } => f
                .debug_struct("MarkDelivered")
                .field("message_id", message_id)
                .field("delivered_at", delivered_at)
                .finish(),
            MirrorWrite::PutReadCursor(cursor) => {
                f.debug_tuple("PutReadCursor").field(cursor).finish()
            }
            MirrorWrite::PutAttachment(att) => f
                .debug_struct("PutAttachment")
                .field("meta", &att.meta)
                .field("bytes", &att.data.len())
                .finish(),
        }
    }
}

impl MirrorWrite {
    fn apply(self, engine: &Engine) -> StorageResult<()> {
        match self {
            MirrorWrite::PutUser(user) => ops::put_user(engine, &user),
            MirrorWrite::PutUserCredentials(creds) => ops::put_user_credentials(engine, &creds),
            MirrorWrite::ChangePassword {
                user_id,
                password_hash,
                deleted_tokens,
                new_session,
            } => ops::change_password(
                engine,
                user_id,
                &password_hash,
                &deleted_tokens,
                new_session.as_ref(),
            ),
            MirrorWrite::PutSession(session) => ops::put_session(engine, &session),
            MirrorWrite::DeleteSession(token) => ops::delete_session(engine, &token),
            MirrorWrite::DeleteSessions(tokens) => ops::delete_sessions(engine, &tokens),
            MirrorWrite::TouchSession {
                token,
                last_seen_at,
            } => ops::touch_session(engine, &token, last_seen_at).map(|_| ()),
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

fn map_open_error(path: &Path, err: EngineError) -> StorageError {
    match err {
        EngineError::UnsupportedVersion { version } => StorageError::CustomDb(format!(
            "custom db file '{}' uses Format v{version}, which is incompatible with db-engine v0.2 (Format v2); remove or archive the legacy file and restart to auto-backfill it from PostgreSQL",
            path.display()
        )),
        EngineError::Locked => StorageError::CustomDb(format!(
            "custom db file '{}' is locked by another process (is another server instance running?)",
            path.display()
        )),
        other => StorageError::CustomDb(format!(
            "failed to open custom db file '{}': {other}",
            path.display()
        )),
    }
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

        let mut opts = OpenOptions::new()
            .lock(true)
            .no_follow(true)
            .recover_torn_tail(true);
        #[cfg(unix)]
        {
            opts = opts.mode(0o600);
        }

        let engine = Engine::open_with_options(&path, opts).map_err(|e| map_open_error(&path, e))?;

        let initial_stats = engine.stats();
        if initial_stats.recovered_bytes > 0 {
            tracing::warn!(
                path = %path.display(),
                recovered_bytes = initial_stats.recovered_bytes,
                live_keys = initial_stats.live_keys,
                "recovered torn tail on custom db open"
            );
        }

        let engine = Arc::new(engine);
        let engine_slot = Arc::new(RwLock::new(Some(Arc::clone(&engine))));
        let active_readers = Arc::new(ActiveReaders::new());
        let compactions = Arc::new(AtomicU64::new(0));

        let (tx, rx) = mpsc::channel::<Command>(WORKER_QUEUE_CAPACITY);
        let (exited_tx, exited_rx) = std::sync::mpsc::channel::<()>();
        let (exited_watch_tx, exited_watch) = watch::channel(false);

        let worker_slot = Arc::clone(&engine_slot);
        let worker_readers = Arc::clone(&active_readers);
        let worker_compactions = Arc::clone(&compactions);
        std::thread::Builder::new()
            .name("db-engine-worker".into())
            .spawn(move || {
                worker_loop(
                    engine,
                    worker_slot,
                    worker_readers,
                    worker_compactions,
                    rx,
                    exited_tx,
                    exited_watch_tx,
                )
            })
            .map_err(|e| StorageError::CustomDb(format!("failed to spawn db-engine worker: {e}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                engine: engine_slot,
                active_readers,
                tx,
                exited_rx: Mutex::new(exited_rx),
                exited_watch,
                compactions,
                path,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Returns an in-memory snapshot of `db-engine` storage and compaction metrics.
    pub fn stats(&self) -> StorageResult<Stats> {
        let guard = self.inner.engine.read().unwrap_or_else(|e| e.into_inner());
        let engine = guard.as_ref().ok_or_else(worker_gone)?;
        Ok(engine.stats())
    }

    /// Returns the number of online compactions completed since this store was opened.
    pub fn compactions(&self) -> u64 {
        self.inner.compactions.load(Ordering::Relaxed)
    }

    /// Triggers an online compaction on the write worker thread, reclaiming dead
    /// space without blocking concurrent readers on Unix.
    pub async fn compact(&self) -> StorageResult<CompactionReport> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .tx
            .send(Command::Compact(reply_tx))
            .await
            .map_err(|_| worker_gone())?;
        reply_rx.await.map_err(|_| worker_gone())?
    }

    pub fn file_size_bytes(&self) -> Option<u64> {
        self.stats()
            .ok()
            .map(|s| s.file_bytes)
            .or_else(|| std::fs::metadata(&self.inner.path).ok().map(|m| m.len()))
    }

    /// Number of write operations currently queued for (or running on) the worker.
    pub fn queue_depth(&self) -> usize {
        self.inner.tx.max_capacity() - self.inner.tx.capacity()
    }

    fn engine(&self) -> StorageResult<Arc<Engine>> {
        let guard = self.inner.engine.read().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(Arc::clone).ok_or_else(worker_gone)
    }

    /// Runs a read closure concurrently against the shared `Arc<Engine>` on
    /// Tokio's blocking pool (lock-free positional `pread` on Unix), returning
    /// its result and execution duration.
    pub(crate) async fn read_timed<F, R>(&self, f: F) -> Timed<R>
    where
        F: FnOnce(&Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        // Acquire the active-reader guard BEFORE cloning `Arc<Engine>` so
        // `worker_loop` shutdown (which clears `engine_slot` and then waits for
        // `active_readers == 0`) cannot miss this reader.
        let reader_guard = self.inner.active_readers.acquire();
        let engine = match self.engine() {
            Ok(e) => e,
            Err(err) => return (Err(err), Duration::ZERO),
        };
        match tokio::task::spawn_blocking(move || {
            // Locals drop in reverse declaration order (even on panic unwind),
            // guaranteeing `engine` is dropped BEFORE `_reader_guard` decrements
            // the active-reader count and wakes shutdown.
            let _reader_guard = reader_guard;
            let engine = engine;
            let started = Instant::now();
            let result = f(&engine);
            drop(engine);
            (result, started.elapsed())
        })
        .await
        {
            Ok(timed) => timed,
            Err(err) => (
                Err(StorageError::Join(format!(
                    "db-engine read task failed: {err}"
                ))),
                Duration::ZERO,
            ),
        }
    }

    async fn read<F, R>(&self, f: F) -> StorageResult<R>
    where
        F: FnOnce(&Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        self.read_timed(f).await.0
    }

    /// Runs a write closure on the serialized FIFO worker thread, returning its
    /// result and the time spent executing it on the worker (excluding queueing delay).
    async fn exec_write_timed<F, R>(&self, f: F) -> Timed<R>
    where
        F: FnOnce(&Engine) -> StorageResult<R> + Send + 'static,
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

    async fn exec_write<F, R>(&self, f: F) -> StorageResult<R>
    where
        F: FnOnce(&Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        self.exec_write_timed(f).await.0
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

    /// Waits until every write operation enqueued before this call has been applied.
    pub async fn flush(&self) -> StorageResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .tx
            .send(Command::Barrier(reply_tx))
            .await
            .map_err(|_| worker_gone())?;
        reply_rx.await.map_err(|_| worker_gone())
    }

    /// Gracefully drains all pending write operations, stops the worker thread,
    /// and drops the shared `Engine` handle (releasing the OS file lock immediately).
    /// Subsequent reads and writes fail cleanly with a `CustomDb("... shut down")`
    /// error. Calling this more than once is harmless.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.inner.tx.send(Command::Shutdown(reply_tx)).await.is_ok() {
            let _ = reply_rx.await;
        }
        let mut watch_rx = self.inner.exited_watch.clone();
        let _ = watch_rx.wait_for(|&exited| exited).await;
    }

    pub async fn put_user(&self, user: User) -> StorageResult<()> {
        self.write(MirrorWrite::PutUser(user)).await
    }

    pub async fn put_user_credentials(&self, creds: UserCredentials) -> StorageResult<()> {
        self.write(MirrorWrite::PutUserCredentials(creds)).await
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        self.read(move |engine| ops::get_user_by_id(engine, id)).await
    }

    pub async fn get_user_by_username(&self, username: String) -> StorageResult<Option<User>> {
        self.read(move |engine| ops::get_user_by_username(engine, &username))
            .await
    }

    pub async fn get_user_credentials_by_username(
        &self,
        username: String,
    ) -> StorageResult<Option<UserCredentials>> {
        self.read(move |engine| ops::get_user_credentials_by_username(engine, &username))
            .await
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        self.read(ops::list_users).await
    }

    pub async fn list_user_credentials(&self) -> StorageResult<Vec<UserCredentials>> {
        self.read(ops::list_user_credentials).await
    }

    pub async fn put_session(&self, session: Session) -> StorageResult<()> {
        self.write(MirrorWrite::PutSession(session)).await
    }

    pub async fn get_session(&self, token: String) -> StorageResult<Option<Session>> {
        self.read(move |engine| ops::get_session(engine, &token))
            .await
    }

    pub async fn delete_session(&self, token: String) -> StorageResult<()> {
        self.write(MirrorWrite::DeleteSession(token)).await
    }

    pub async fn delete_sessions(&self, tokens: Vec<String>) -> StorageResult<()> {
        self.write(MirrorWrite::DeleteSessions(tokens)).await
    }

    pub async fn touch_session(
        &self,
        token: String,
        last_seen_at: OffsetDateTime,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::TouchSession {
            token,
            last_seen_at,
        })
        .await
    }

    pub async fn list_sessions(&self) -> StorageResult<Vec<Session>> {
        self.read(ops::list_sessions).await
    }

    pub async fn list_user_sessions(&self, user_id: Uuid) -> StorageResult<Vec<Session>> {
        self.read(move |engine| ops::list_user_sessions(engine, user_id))
            .await
    }

    /// Idempotently purges all pre-v4 sessions from `db-engine` once (gated on
    /// `meta:auth_v4_migrated`) so upgraded deployments never retain raw legacy
    /// bearer tokens or drift from PostgreSQL migration `0004_auth_passwords.sql`.
    pub async fn purge_sessions_for_migration_v4(&self) -> StorageResult<usize> {
        self.exec_write(ops::purge_sessions_for_migration_v4).await
    }

    /// Returns `true` if the one-time v7 session migration marker (`meta:session_v7_migrated`)
    /// has already been recorded in `db-engine`.
    pub async fn is_session_v7_migrated(&self) -> StorageResult<bool> {
        self.read(|engine| Ok(engine.contains_key(SESSION_V7_MIGRATED_KEY.as_bytes())))
            .await
    }

    /// Atomically updates `user_id`'s `password_hash`, deletes `deleted_tokens`, and
    /// optionally inserts `new_session` in a single `WriteBatch`.
    pub async fn change_password(
        &self,
        user_id: Uuid,
        password_hash: String,
        deleted_tokens: Vec<String>,
        new_session: Option<Session>,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::ChangePassword {
            user_id,
            password_hash,
            deleted_tokens,
            new_session,
        })
        .await
    }

    /// Idempotently syncs existing sessions from PostgreSQL once after migration
    /// `0007_session_management.sql` (gated on `meta:session_v7_migrated`) so
    /// upgraded `db-engine` files match Postgres-generated `id` and `last_seen_at`.
    pub async fn sync_sessions_for_migration_v7(
        &self,
        pg_sessions: Vec<Session>,
    ) -> StorageResult<usize> {
        self.exec_write(move |engine| ops::sync_sessions_for_migration_v7(engine, &pg_sessions))
            .await
    }

    /// Removes all sessions whose `expires_at` is missing or at/before `now`
    /// (or whose `last_seen_at` is at/before `idle_cutoff` when set),
    /// returning the number of session records deleted.
    pub async fn delete_expired_sessions(
        &self,
        now: OffsetDateTime,
        idle_cutoff: Option<OffsetDateTime>,
    ) -> StorageResult<usize> {
        self.exec_write(move |engine| ops::delete_expired_sessions(engine, now, idle_cutoff))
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
        self.read(move |engine| ops::get_conversation(engine, id))
            .await
    }

    pub async fn list_user_conversations(&self, user_id: Uuid) -> StorageResult<Vec<Conversation>> {
        self.read(move |engine| ops::list_user_conversations(engine, user_id))
            .await
    }

    pub async fn list_all_conversations(&self) -> StorageResult<Vec<Conversation>> {
        self.read(ops::list_all_conversations).await
    }

    /// Stores a message, preserving an already-recorded `delivered_at`.
    pub async fn put_message(&self, msg: Message) -> StorageResult<()> {
        self.write(MirrorWrite::PutMessage(msg)).await
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        self.read(move |engine| ops::get_message(engine, id)).await
    }

    pub async fn list_messages(
        &self,
        conversation_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.read(move |engine| ops::list_messages(engine, conversation_id, after_seq, limit))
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
        self.read(move |engine| {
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
        self.read(move |engine| {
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
        self.read(move |engine| {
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
        self.read(ops::list_all_messages).await
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        self.read(move |engine| ops::list_undelivered_messages(engine, recipient_id))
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
        self.exec_write(move |engine| ops::mark_message_delivered(engine, message_id, delivered_at))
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
        self.read(move |engine| ops::get_read_cursor(engine, conversation_id, user_id))
            .await
    }

    pub async fn list_all_read_cursors(&self) -> StorageResult<Vec<ReadCursor>> {
        self.read(ops::list_all_read_cursors).await
    }

    pub async fn get_member_visible_from_seq(
        &self,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.read(move |engine| ops::get_member_visible_from_seq(engine, conversation_id, user_id))
            .await
    }

    pub async fn list_all_member_visibilities(&self) -> StorageResult<Vec<MemberVisibility>> {
        self.read(ops::list_all_member_visibilities).await
    }

    pub async fn get_attachment_max_message_seq(
        &self,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        self.read(move |engine| {
            ops::get_attachment_max_message_seq(engine, conversation_id, attachment_id)
        })
        .await
    }

    pub async fn list_user_conversation_summaries(
        &self,
        user_id: Uuid,
    ) -> StorageResult<Vec<ConversationSummary>> {
        self.read(move |engine| ops::list_user_conversation_summaries(engine, user_id))
            .await
    }

    pub async fn put_attachment(&self, att: Attachment) -> StorageResult<()> {
        self.write(MirrorWrite::PutAttachment(att)).await
    }

    pub async fn get_attachment(&self, id: Uuid) -> StorageResult<Option<Attachment>> {
        self.read(move |engine| ops::get_attachment(engine, id))
            .await
    }

    pub async fn get_attachment_meta(&self, id: Uuid) -> StorageResult<Option<AttachmentMeta>> {
        self.read(move |engine| ops::get_attachment_meta(engine, id))
            .await
    }

    pub async fn list_all_attachment_metas(&self) -> StorageResult<Vec<AttachmentMeta>> {
        self.read(ops::list_all_attachment_metas).await
    }

    // ---- Secondary-index audit helpers (used by `MirroredStore::run_full_audit`) ----

    /// Resolves each username through the raw `user_by_name:{username}` index,
    /// returning the indexed user ID (if any) in the same order as `usernames`.
    pub async fn verify_user_by_name(
        &self,
        usernames: Vec<String>,
    ) -> StorageResult<Vec<Option<Uuid>>> {
        self.read(move |engine| {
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
        self.read(move |engine| {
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
        self.read(move |engine| {
            user_ids
                .iter()
                .map(|&id| Ok(get_json(engine, &user_undelivered_key(id))?.unwrap_or_default()))
                .collect()
        })
        .await
    }

    pub async fn get_backfill_state(&self) -> StorageResult<Option<String>> {
        self.read(|engine| match engine.get(BACKFILL_STATE_KEY.as_bytes()) {
            Ok(Some(bytes)) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|e| StorageError::CustomDb(format!("invalid utf-8 backfill state: {e}"))),
            Ok(None) => Ok(None),
            Err(e) => Err(StorageError::CustomDb(e.to_string())),
        })
        .await
    }

    pub async fn set_backfill_state(&self, state: &'static str) -> StorageResult<()> {
        self.exec_write(move |engine| {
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
        self.exec_write(move |engine| {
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
        self.read(move |engine| {
            engine
                .get(key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))
        })
        .await
    }
}

fn make_job<F, R>(f: F) -> (Command, oneshot::Receiver<Timed<R>>)
where
    F: FnOnce(&Engine) -> StorageResult<R> + Send + 'static,
    R: Send + 'static,
{
    let (reply_tx, reply_rx) = oneshot::channel();
    let job: Job = Box::new(move |engine: &Engine| {
        let started = Instant::now();
        let result = f(engine);
        let _ = reply_tx.send((result, started.elapsed()));
    });
    (Command::Job(job), reply_rx)
}

#[derive(Debug, Default)]
struct AutoCompactState {
    next_compact_allowed_at: Option<Instant>,
    consecutive_failures: u32,
}

impl AutoCompactState {
    fn is_in_cooldown(&self, now: Instant) -> bool {
        self.next_compact_allowed_at
            .is_some_and(|allowed_at| now < allowed_at)
    }

    fn record_failure(&mut self, now: Instant) -> Duration {
        let shift = self.consecutive_failures.min(10);
        let secs = AUTO_COMPACT_ERROR_BACKOFF_BASE
            .as_secs()
            .saturating_mul(1u64 << shift)
            .min(AUTO_COMPACT_ERROR_BACKOFF_MAX.as_secs());
        let backoff = Duration::from_secs(secs);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.next_compact_allowed_at = Some(now + backoff);
        backoff
    }

    fn record_success(&mut self, still_above_threshold: bool, now: Instant) {
        self.consecutive_failures = 0;
        if still_above_threshold {
            self.next_compact_allowed_at = Some(now + AUTO_COMPACT_NON_SHRINK_COOLDOWN);
        } else {
            self.next_compact_allowed_at = None;
        }
    }
}

fn should_auto_compact(stats: &Stats) -> bool {
    stats.dead_bytes >= AUTO_COMPACT_MIN_DEAD_BYTES
        && (stats.dead_bytes.saturating_mul(4) >= stats.file_bytes
            || stats.dead_bytes >= AUTO_COMPACT_MAX_DEAD_BYTES)
}

fn maybe_auto_compact(
    engine: &Engine,
    compactions: &AtomicU64,
    state: &mut AutoCompactState,
) {
    let now = Instant::now();
    if state.is_in_cooldown(now) {
        return;
    }
    let attempt = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let stats = engine.stats();
        if !should_auto_compact(&stats) {
            return None;
        }
        let res = engine.compact();
        let still_above = if res.is_ok() {
            should_auto_compact(&engine.stats())
        } else {
            false
        };
        Some((stats, res, still_above))
    }));
    match attempt {
        Ok(None) => {}
        Ok(Some((_, Ok(report), still_above))) => {
            let count = compactions.fetch_add(1, Ordering::Relaxed) + 1;
            state.record_success(still_above, Instant::now());
            tracing::info!(
                compactions = count,
                live_keys = report.live_keys,
                bytes_before = report.bytes_before,
                bytes_after = report.bytes_after,
                reclaimed_bytes = report.bytes_before.saturating_sub(report.bytes_after),
                cooldown_secs = if still_above {
                    AUTO_COMPACT_NON_SHRINK_COOLDOWN.as_secs()
                } else {
                    0
                },
                "completed automatic online custom db compaction"
            );
        }
        Ok(Some((stats, Err(err), _))) => {
            let backoff = state.record_failure(Instant::now());
            tracing::warn!(
                error = %err,
                dead_bytes = stats.dead_bytes,
                file_bytes = stats.file_bytes,
                consecutive_failures = state.consecutive_failures,
                backoff_secs = backoff.as_secs(),
                "automatic online custom db compaction failed"
            );
        }
        Err(_) => {
            let backoff = state.record_failure(Instant::now());
            tracing::error!(
                consecutive_failures = state.consecutive_failures,
                backoff_secs = backoff.as_secs(),
                "automatic online custom db compaction panicked; worker continues"
            );
        }
    }
}

fn worker_loop(
    engine: Arc<Engine>,
    engine_slot: Arc<RwLock<Option<Arc<Engine>>>>,
    active_readers: Arc<ActiveReaders>,
    compactions: Arc<AtomicU64>,
    mut rx: mpsc::Receiver<Command>,
    exited_tx: std::sync::mpsc::Sender<()>,
    exited_watch_tx: watch::Sender<bool>,
) {
    let mut shutdown_reply = None;
    let mut auto_compact = AutoCompactState::default();
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            Command::Job(job) => {
                // A panicking job drops its reply sender (surfacing as a Join error
                // to the caller) but must not take the whole mirror down.
                if std::panic::catch_unwind(AssertUnwindSafe(|| job(&engine))).is_err() {
                    tracing::error!("db-engine job panicked; worker continues");
                } else {
                    maybe_auto_compact(&engine, &compactions, &mut auto_compact);
                }
            }
            Command::Compact(reply) => {
                match std::panic::catch_unwind(AssertUnwindSafe(|| {
                    let res = engine
                        .compact()
                        .map_err(|e| StorageError::CustomDb(e.to_string()));
                    let still_above = if res.is_ok() {
                        should_auto_compact(&engine.stats())
                    } else {
                        false
                    };
                    (res, still_above)
                })) {
                    Ok((res, still_above)) => {
                        if let Ok(report) = &res {
                            let count = compactions.fetch_add(1, Ordering::Relaxed) + 1;
                            auto_compact.record_success(still_above, Instant::now());
                            tracing::info!(
                                compactions = count,
                                live_keys = report.live_keys,
                                bytes_before = report.bytes_before,
                                bytes_after = report.bytes_after,
                                reclaimed_bytes =
                                    report.bytes_before.saturating_sub(report.bytes_after),
                                "completed online custom db compaction"
                            );
                        }
                        let _ = reply.send(res);
                    }
                    Err(_) => {
                        tracing::error!("db-engine compaction panicked; worker continues");
                        let _ = reply.send(Err(StorageError::Join(
                            "db-engine compaction panicked".into(),
                        )));
                    }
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
    // (its callers observe a "worker dropped the request" error). Drop both the
    // worker's `Arc<Engine>` and the shared slot so no new readers can acquire
    // a handle, then wait for any in-flight `spawn_blocking` readers to drop
    // their `Arc<Engine>` clones so the OS file lock is released before
    // signalling shutdown completion.
    rx.close();
    drop(engine);
    {
        let mut guard = engine_slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
    active_readers.wait_zero(DROP_DRAIN_TIMEOUT);

    let _ = exited_watch_tx.send(true);
    if let Some(reply) = shutdown_reply {
        let _ = reply.send(());
    }
    let _ = exited_tx.send(());
}

/// Synchronous domain operations against `db-engine` v0.2.
///
/// Write operations run exclusively on the FIFO worker thread and commit via atomic
/// single-frame `WriteBatch` calls; read operations run concurrently against the
/// shared `&Engine` handle via `spawn_blocking`.
pub(crate) mod ops {
    use super::*;

    pub(crate) fn put_user(engine: &Engine, user: &User) -> StorageResult<()> {
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &user_key(user.id), user)?;
        batch.set(
            user_by_name_key(&user.username).into_bytes(),
            user.id.to_string().into_bytes(),
        );
        commit_batch(engine, &batch)
    }

    pub(crate) fn put_user_credentials(
        engine: &Engine,
        creds: &UserCredentials,
    ) -> StorageResult<()> {
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &user_key(creds.user.id), creds)?;
        batch.set(
            user_by_name_key(&creds.user.username).into_bytes(),
            creds.user.id.to_string().into_bytes(),
        );
        commit_batch(engine, &batch)
    }

    pub(crate) fn get_user_by_id(engine: &Engine, id: Uuid) -> StorageResult<Option<User>> {
        get_json(engine, &user_key(id))
    }

    pub(crate) fn get_user_by_username(
        engine: &Engine,
        username: &str,
    ) -> StorageResult<Option<User>> {
        let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
            return Ok(None);
        };
        get_json(engine, &user_key(id))
    }

    pub(crate) fn get_user_credentials_by_username(
        engine: &Engine,
        username: &str,
    ) -> StorageResult<Option<UserCredentials>> {
        let Some(id) = get_uuid(engine, &user_by_name_key(username))? else {
            return Ok(None);
        };
        get_json(engine, &user_key(id))
    }

    pub(crate) fn list_users(engine: &Engine) -> StorageResult<Vec<User>> {
        let entries = scan_prefix(engine, b"user:")?;
        let mut users = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            users.push(serde_json::from_slice::<User>(&bytes)?);
        }
        users.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(users)
    }

    pub(crate) fn list_user_credentials(engine: &Engine) -> StorageResult<Vec<UserCredentials>> {
        let entries = scan_prefix(engine, b"user:")?;
        let mut users = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            users.push(serde_json::from_slice::<UserCredentials>(&bytes)?);
        }
        users.sort_by(|a, b| {
            a.user
                .created_at
                .cmp(&b.user.created_at)
                .then(a.user.id.cmp(&b.user.id))
        });
        Ok(users)
    }

    pub(crate) fn put_session(engine: &Engine, session: &Session) -> StorageResult<()> {
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &session_key(&session.token), session)?;
        commit_batch(engine, &batch)
    }

    pub(crate) fn get_session(engine: &Engine, token: &str) -> StorageResult<Option<Session>> {
        get_json(engine, &session_key(token))
    }

    pub(crate) fn delete_session(engine: &Engine, token: &str) -> StorageResult<()> {
        let key = session_key(token);
        if !engine.contains_key(key.as_bytes()) {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        batch.delete(key.into_bytes());
        commit_batch(engine, &batch)
    }

    pub(crate) fn delete_sessions(engine: &Engine, tokens: &[String]) -> StorageResult<()> {
        if tokens.is_empty() {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        let mut any = false;
        for token in tokens {
            let key = session_key(token);
            if engine.contains_key(key.as_bytes()) {
                batch.delete(key.into_bytes());
                any = true;
            }
        }
        if !any {
            return Ok(());
        }
        commit_batch(engine, &batch)
    }

    pub(crate) fn change_password(
        engine: &Engine,
        user_id: Uuid,
        password_hash: &str,
        deleted_tokens: &[String],
        new_session: Option<&Session>,
    ) -> StorageResult<()> {
        let Some(mut creds) = get_json::<UserCredentials>(engine, &user_key(user_id))? else {
            return Err(StorageError::NotFound(format!(
                "user {user_id} missing in custom db during change_password"
            )));
        };
        creds.password_hash = Some(password_hash.to_string());

        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &user_key(creds.user.id), &creds)?;
        batch.set(
            user_by_name_key(&creds.user.username).into_bytes(),
            creds.user.id.to_string().into_bytes(),
        );
        for token in deleted_tokens {
            let key = session_key(token);
            if engine.contains_key(key.as_bytes()) {
                batch.delete(key.into_bytes());
            }
        }
        if let Some(session) = new_session {
            batch_put_json(&mut batch, &session_key(&session.token), session)?;
        }
        commit_batch(engine, &batch)
    }

    pub(crate) fn touch_session(
        engine: &Engine,
        token: &str,
        last_seen_at: OffsetDateTime,
    ) -> StorageResult<bool> {
        let key = session_key(token);
        let Some(mut session) = get_json::<Session>(engine, &key)? else {
            return Err(StorageError::NotFound(
                "session missing in custom db during touch_session".into(),
            ));
        };
        if session.last_seen_at >= last_seen_at {
            return Ok(false);
        }
        session.last_seen_at = last_seen_at;
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &key, &session)?;
        commit_batch(engine, &batch)?;
        Ok(true)
    }

    pub(crate) fn list_sessions(engine: &Engine) -> StorageResult<Vec<Session>> {
        let entries = scan_prefix(engine, b"session:")?;
        let mut sessions = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            sessions.push(serde_json::from_slice::<Session>(&bytes)?);
        }
        sessions.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.token.cmp(&b.token)));
        Ok(sessions)
    }

    pub(crate) fn list_user_sessions(
        engine: &Engine,
        user_id: Uuid,
    ) -> StorageResult<Vec<Session>> {
        let entries = scan_prefix(engine, b"session:")?;
        let mut sessions = Vec::new();
        for (_, bytes) in entries {
            let session: Session = serde_json::from_slice(&bytes)?;
            if session.user_id == user_id {
                sessions.push(session);
            }
        }
        sessions.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then(b.id.cmp(&a.id))
        });
        Ok(sessions)
    }

    pub(crate) fn purge_sessions_for_migration_v4(engine: &Engine) -> StorageResult<usize> {
        if engine.contains_key(AUTH_V4_MIGRATED_KEY.as_bytes()) {
            return Ok(0);
        }
        let keys = engine.keys_with_prefix(b"session:");
        let purged = keys.len();
        let mut batch = WriteBatch::new();
        for key in keys {
            batch.delete(key);
        }
        batch.set(AUTH_V4_MIGRATED_KEY.as_bytes(), b"1");
        commit_batch(engine, &batch)?;
        Ok(purged)
    }

    pub(crate) fn sync_sessions_for_migration_v7(
        engine: &Engine,
        pg_sessions: &[Session],
    ) -> StorageResult<usize> {
        if engine.contains_key(SESSION_V7_MIGRATED_KEY.as_bytes()) {
            return Ok(0);
        }
        let existing_keys = engine.keys_with_prefix(b"session:");
        let mut batch = WriteBatch::new();
        for key in existing_keys {
            batch.delete(key);
        }
        for session in pg_sessions {
            batch_put_json(&mut batch, &session_key(&session.token), session)?;
        }
        batch.set(SESSION_V7_MIGRATED_KEY.as_bytes(), b"1");
        commit_batch(engine, &batch)?;
        Ok(pg_sessions.len())
    }

    pub(crate) fn delete_expired_sessions(
        engine: &Engine,
        now: OffsetDateTime,
        idle_cutoff: Option<OffsetDateTime>,
    ) -> StorageResult<usize> {
        let entries = scan_prefix(engine, b"session:")?;
        if entries.is_empty() {
            return Ok(0);
        }
        let mut batch = WriteBatch::new();
        let mut removed = 0usize;
        for (key, bytes) in entries {
            let session: Session = serde_json::from_slice(&bytes)?;
            let abs_expired = session.expires_at.is_none_or(|exp| exp <= now);
            let idle_expired = idle_cutoff.is_some_and(|cutoff| session.last_seen_at <= cutoff);
            if abs_expired || idle_expired {
                batch.delete(key);
                removed += 1;
            }
        }
        commit_batch(engine, &batch)?;
        Ok(removed)
    }

    pub(crate) fn put_conversation(engine: &Engine, mut conv: Conversation) -> StorageResult<()> {
        conv.members.sort();
        conv.members.dedup();
        // Never regress `last_seq`: an idempotent re-put of a conversation (e.g.
        // get-or-create racing with message writes) may carry a stale value.
        let mut batch = WriteBatch::new();
        let mut conv_changed = true;
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
            if existing == conv {
                conv_changed = false;
            }
        }
        if conv_changed {
            batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
        }
        stage_index_conversation(engine, &mut batch, &conv, None)?;
        commit_batch(engine, &batch)
    }

    pub(crate) fn add_conversation_member(
        engine: &Engine,
        mut conv: Conversation,
        added_user_id: Uuid,
        visible_from_seq: i64,
    ) -> StorageResult<()> {
        conv.members.sort();
        conv.members.dedup();
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
        }
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
        batch_put_json(
            &mut batch,
            &conv_member_visible_from_key(conv.id, added_user_id),
            &visible_from_seq,
        )?;
        batch_put_json(
            &mut batch,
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
        batch_put_json(
            &mut batch,
            &conv_unread_seqs_key(conv.id, added_user_id),
            &unread_seqs,
        )?;
        stage_index_conversation(engine, &mut batch, &conv, Some(added_user_id))?;
        commit_batch(engine, &batch)
    }

    pub(crate) fn put_member_visibility(
        engine: &Engine,
        vis: MemberVisibility,
    ) -> StorageResult<()> {
        let mut batch = WriteBatch::new();
        batch_put_json(
            &mut batch,
            &conv_member_visible_from_key(vis.conversation_id, vis.user_id),
            &vis.visible_from_seq,
        )?;
        let unread_key = conv_unread_seqs_key(vis.conversation_id, vis.user_id);
        if let Some(mut seqs) = get_json::<Vec<i64>>(engine, &unread_key)? {
            let before = seqs.len();
            seqs.retain(|&s| s > vis.visible_from_seq);
            if seqs.len() != before {
                batch_put_json(&mut batch, &unread_key, &seqs)?;
            }
        }
        commit_batch(engine, &batch)
    }

    pub(crate) fn remove_conversation_member(
        engine: &Engine,
        mut conv: Conversation,
        removed_user_id: Uuid,
    ) -> StorageResult<()> {
        conv.members.sort();
        conv.members.dedup();
        if let Some(existing) = get_json::<Conversation>(engine, &conv_key(conv.id))? {
            conv.last_seq = existing.last_seq.max(conv.last_seq);
        }
        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &conv_key(conv.id), &conv)?;
        stage_index_conversation(engine, &mut batch, &conv, None)?;
        batch_remove_item(engine, &mut batch, &user_convs_key(removed_user_id), &conv.id)?;
        let rc_key = read_cursor_key(conv.id, removed_user_id);
        if engine.contains_key(rc_key.as_bytes()) {
            batch.delete(rc_key.into_bytes());
        }
        let vis_key = conv_member_visible_from_key(conv.id, removed_user_id);
        if engine.contains_key(vis_key.as_bytes()) {
            batch.delete(vis_key.into_bytes());
        }
        let unread_key = conv_unread_seqs_key(conv.id, removed_user_id);
        if engine.contains_key(unread_key.as_bytes()) {
            batch.delete(unread_key.into_bytes());
        }
        commit_batch(engine, &batch)
    }

    fn stage_index_conversation(
        engine: &Engine,
        batch: &mut WriteBatch,
        conv: &Conversation,
        skip_unread_for_member: Option<Uuid>,
    ) -> StorageResult<()> {
        if let Some(ref direct_key) = conv.direct_key {
            let key = conv_direct_key(direct_key);
            if get_uuid(engine, &key)? != Some(conv.id) {
                batch.set(key.into_bytes(), conv.id.to_string().into_bytes());
            }
        }
        for &member_id in &conv.members {
            batch_append_unique(engine, batch, &user_convs_key(member_id), conv.id)?;
            if skip_unread_for_member == Some(member_id) {
                continue;
            }
            let unread_key = conv_unread_seqs_key(conv.id, member_id);
            if !engine.contains_key(unread_key.as_bytes()) {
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
                batch_put_json(batch, &unread_key, &unread_seqs)?;
            }
        }
        Ok(())
    }

    pub(crate) fn get_conversation(
        engine: &Engine,
        id: Uuid,
    ) -> StorageResult<Option<Conversation>> {
        get_json(engine, &conv_key(id))
    }

    pub(crate) fn list_user_conversations(
        engine: &Engine,
        user_id: Uuid,
    ) -> StorageResult<Vec<Conversation>> {
        let conv_ids: Vec<Uuid> = get_json(engine, &user_convs_key(user_id))?.unwrap_or_default();
        let mut convs = Vec::with_capacity(conv_ids.len());
        for conv_id in conv_ids {
            if let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? {
                convs.push(conv);
            }
        }
        convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(convs)
    }

    pub(crate) fn list_all_conversations(engine: &Engine) -> StorageResult<Vec<Conversation>> {
        let entries = scan_prefix(engine, b"conv:")?;
        let mut convs = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            convs.push(serde_json::from_slice::<Conversation>(&bytes)?);
        }
        convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(convs)
    }

    pub(crate) fn put_message(engine: &Engine, mut msg: Message) -> StorageResult<()> {
        // Preserve an already-recorded delivery: a late/retried put of the original
        // (undelivered) message must not resurrect it in the undelivered queue.
        if let Some(existing) = get_json::<Message>(engine, &msg_key(msg.id))?
            && existing.delivered_at.is_some()
        {
            msg.delivered_at = existing.delivered_at;
        }

        let mut batch = WriteBatch::new();
        batch_put_json(&mut batch, &msg_key(msg.id), &msg)?;
        batch.set(
            conv_msg_key(msg.conversation_id, msg.seq).into_bytes(),
            msg.id.to_string().into_bytes(),
        );

        if let Some(ref att) = msg.attachment {
            let max_seq_key = att_msg_max_seq_key(msg.conversation_id, att.id);
            let cur_max = get_json::<i64>(engine, &max_seq_key)?;
            if cur_max.is_none_or(|cur| msg.seq > cur) {
                batch_put_json(&mut batch, &max_seq_key, &msg.seq)?;
            }
        }

        let conv = get_json::<Conversation>(engine, &conv_key(msg.conversation_id))?;
        if let Some(mut conv_val) = conv.clone()
            && msg.seq > conv_val.last_seq
        {
            conv_val.last_seq = msg.seq;
            batch_put_json(&mut batch, &conv_key(conv_val.id), &conv_val)?;
        }

        // Maintain O(1) pointer-based latest-message index (36-byte UUID string -> `msg:{id}`).
        let latest_key = conv_latest_msg_key(msg.conversation_id);
        let should_update_latest = match get_uuid(engine, &latest_key)? {
            Some(cur_id) if cur_id == msg.id => false,
            Some(cur_id) => match get_json::<Message>(engine, &msg_key(cur_id))? {
                Some(cur_msg) => msg.seq >= cur_msg.seq,
                None => true,
            },
            None => true,
        };
        if should_update_latest {
            batch.set(latest_key.into_bytes(), msg.id.to_string().into_bytes());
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
                    batch_put_json(&mut batch, &unread_key, &seqs)?;
                }
            }
        }

        if let Some(recipient_id) = msg.recipient_id
            && msg.delivered_at.is_none()
        {
            batch_append_unique(engine, &mut batch, &user_undelivered_key(recipient_id), msg.id)?;
        }

        commit_batch(engine, &batch)
    }

    pub(crate) fn get_message(engine: &Engine, id: Uuid) -> StorageResult<Option<Message>> {
        get_json(engine, &msg_key(id))
    }

    fn message_at_seq(
        engine: &Engine,
        conversation_id: Uuid,
        seq: i64,
    ) -> StorageResult<Option<Message>> {
        let Some(msg_id) = get_uuid(engine, &conv_msg_key(conversation_id, seq))? else {
            return Ok(None);
        };
        get_json::<Message>(engine, &msg_key(msg_id))
    }

    pub(crate) fn list_messages(
        engine: &Engine,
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
        engine: &Engine,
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
        engine: &Engine,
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
        engine: &Engine,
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

    pub(crate) fn list_all_messages(engine: &Engine) -> StorageResult<Vec<Message>> {
        let entries = scan_prefix(engine, b"msg:")?;
        let mut messages = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            messages.push(serde_json::from_slice::<Message>(&bytes)?);
        }
        messages.sort_by(|a, b| {
            a.conversation_id
                .cmp(&b.conversation_id)
                .then(a.seq.cmp(&b.seq))
        });
        Ok(messages)
    }

    pub(crate) fn list_undelivered_messages(
        engine: &Engine,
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
        engine: &Engine,
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    ) -> StorageResult<Message> {
        let Some(mut msg) = get_json::<Message>(engine, &msg_key(message_id))? else {
            return Err(StorageError::NotFound(format!(
                "message '{message_id}' not found in custom db"
            )));
        };
        let mut batch = WriteBatch::new();
        if msg.delivered_at.is_none() {
            msg.delivered_at = Some(delivered_at);
            batch_put_json(&mut batch, &msg_key(msg.id), &msg)?;
        }
        if let Some(recipient_id) = msg.recipient_id {
            batch_remove_item(engine, &mut batch, &user_undelivered_key(recipient_id), &msg.id)?;
        }
        commit_batch(engine, &batch)?;
        Ok(msg)
    }

    pub(crate) fn put_read_cursor(engine: &Engine, mut cursor: ReadCursor) -> StorageResult<()> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(cursor.conversation_id))?
        else {
            return Ok(());
        };
        if !conv.has_member(cursor.user_id) {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        let key = read_cursor_key(cursor.conversation_id, cursor.user_id);
        let unchanged = if let Some(existing) = get_json::<ReadCursor>(engine, &key)? {
            cursor.last_read_seq = existing.last_read_seq.max(cursor.last_read_seq);
            existing == cursor
        } else {
            false
        };
        if !unchanged {
            batch_put_json(&mut batch, &key, &cursor)?;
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
                batch_put_json(&mut batch, &unread_key, &seqs)?;
            }
        }
        commit_batch(engine, &batch)
    }

    pub(crate) fn get_read_cursor(
        engine: &Engine,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> StorageResult<Option<ReadCursor>> {
        let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
            return Ok(None);
        };
        if !conv.has_member(user_id) {
            return Ok(None);
        }
        let last_read_seq =
            get_json::<ReadCursor>(engine, &read_cursor_key(conversation_id, user_id))?
                .map(|c| c.last_read_seq)
                .unwrap_or(0);
        Ok(Some(ReadCursor {
            conversation_id,
            user_id,
            last_read_seq,
        }))
    }

    pub(crate) fn list_all_read_cursors(engine: &Engine) -> StorageResult<Vec<ReadCursor>> {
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
        engine: &Engine,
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
        engine: &Engine,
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
        engine: &Engine,
        conversation_id: Uuid,
        attachment_id: Uuid,
    ) -> StorageResult<Option<i64>> {
        let seq = get_json::<i64>(
            engine,
            &att_msg_max_seq_key(conversation_id, attachment_id),
        )?;
        // Sentinel `0` indicates an uploaded attachment not yet linked to any message.
        Ok(seq.filter(|&s| s > 0))
    }

    pub(crate) fn list_user_conversation_summaries(
        engine: &Engine,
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

            let last_message = match get_uuid(engine, &conv_latest_msg_key(conv.id))? {
                Some(msg_id) => get_json::<Message>(engine, &msg_key(msg_id))?,
                None if conv.last_seq > 0 => message_at_seq(engine, conv.id, conv.last_seq)?,
                None => None,
            }
            .filter(|m| m.seq > visible_from_seq);

            let effective_read_seq = last_read_seq.max(visible_from_seq);
            let unread_count = get_json::<Vec<i64>>(engine, &conv_unread_seqs_key(conv.id, user_id))?
                .map(|seqs| seqs.iter().filter(|&&s| s > effective_read_seq).count() as i64)
                .unwrap_or(0);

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

    pub(crate) fn put_attachment(engine: &Engine, att: &Attachment) -> StorageResult<()> {
        // Store raw binary image bytes losslessly without JSON/base64 overhead,
        // paired with JSON metadata and an O(1) `att_msg_max_seq` sentinel in one batch.
        let mut batch = WriteBatch::new();
        batch.set(att_data_key(att.meta.id).into_bytes(), att.data.clone());
        batch_put_json(&mut batch, &att_meta_key(att.meta.id), &att.meta)?;
        // Seed sentinel `0` ("uploaded, not yet linked to any message") if absent so
        // `get_attachment_max_message_seq` resolves unattached uploads in O(1).
        // `ops::put_message` overwrites `0` with the positive `msg.seq` once linked.
        let max_seq_key = att_msg_max_seq_key(att.meta.conversation_id, att.meta.id);
        if !engine.contains_key(max_seq_key.as_bytes()) {
            batch_put_json(&mut batch, &max_seq_key, &0i64)?;
        }
        commit_batch(engine, &batch)
    }

    pub(crate) fn get_attachment_meta(
        engine: &Engine,
        id: Uuid,
    ) -> StorageResult<Option<AttachmentMeta>> {
        get_json(engine, &att_meta_key(id))
    }

    pub(crate) fn get_attachment(
        engine: &Engine,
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
        engine: &Engine,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        let entries = scan_prefix(engine, b"att_meta:")?;
        let mut metas = Vec::with_capacity(entries.len());
        for (_, bytes) in entries {
            metas.push(serde_json::from_slice::<AttachmentMeta>(&bytes)?);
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

fn commit_batch(engine: &Engine, batch: &WriteBatch) -> StorageResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    engine
        .write_batch(batch)
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

fn batch_put_json<T: Serialize>(
    batch: &mut WriteBatch,
    key: &str,
    value: &T,
) -> StorageResult<()> {
    let bytes = serde_json::to_vec(value)?;
    batch.set(key.as_bytes(), bytes);
    Ok(())
}

fn scan_prefix(engine: &Engine, prefix: &[u8]) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
    engine
        .scan_prefix(prefix)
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

fn get_json<T: DeserializeOwned>(engine: &Engine, key: &str) -> StorageResult<Option<T>> {
    let Some(bytes) = get_bytes(engine, key)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)?;
    Ok(Some(value))
}

fn batch_append_unique<T>(
    engine: &Engine,
    batch: &mut WriteBatch,
    key: &str,
    item: T,
) -> StorageResult<()>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let mut items: Vec<T> = get_json(engine, key)?.unwrap_or_default();
    if !items.contains(&item) {
        items.push(item);
        batch_put_json(batch, key, &items)?;
    }
    Ok(())
}

fn batch_remove_item<T>(
    engine: &Engine,
    batch: &mut WriteBatch,
    key: &str,
    target: &T,
) -> StorageResult<()>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let mut items: Vec<T> = get_json(engine, key)?.unwrap_or_default();
    let orig_len = items.len();
    items.retain(|x| x != target);
    if items.len() != orig_len {
        batch_put_json(batch, key, &items)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_compact_state_exponential_backoff_and_cooldown() {
        let mut state = AutoCompactState::default();
        let t0 = Instant::now();
        assert!(!state.is_in_cooldown(t0));

        // Repeated failures back off 30s -> 60s -> 120s -> 240s -> 480s -> 600s (capped).
        let expected_secs = [30, 60, 120, 240, 480, 600, 600];
        let mut now = t0;
        for (idx, &secs) in expected_secs.iter().enumerate() {
            let backoff = state.record_failure(now);
            assert_eq!(backoff, Duration::from_secs(secs), "failure #{}", idx + 1);
            assert_eq!(state.consecutive_failures, (idx + 1) as u32);
            assert!(state.is_in_cooldown(now));
            assert!(state.is_in_cooldown(now + Duration::from_secs(secs - 1)));
            assert!(!state.is_in_cooldown(now + Duration::from_secs(secs)));
            now += Duration::from_secs(secs);
        }

        // Success that remains above threshold resets failure count and applies 60s cooldown.
        state.record_success(true, now);
        assert_eq!(state.consecutive_failures, 0);
        assert!(state.is_in_cooldown(now + Duration::from_secs(59)));
        assert!(!state.is_in_cooldown(now + Duration::from_secs(60)));

        // Success that drops below threshold clears cooldown completely.
        state.record_failure(now);
        assert!(state.is_in_cooldown(now));
        state.record_success(false, now);
        assert_eq!(state.consecutive_failures, 0);
        assert!(!state.is_in_cooldown(now));
    }

    #[test]
    fn active_readers_wait_zero_waits_for_all_guards() {
        let readers = Arc::new(ActiveReaders::new());
        let g1 = readers.acquire();
        let g2 = readers.acquire();

        let readers_waiter = Arc::clone(&readers);
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            readers_waiter.wait_zero(Duration::from_secs(5));
            started.elapsed()
        });

        std::thread::sleep(Duration::from_millis(30));
        drop(g1);
        std::thread::sleep(Duration::from_millis(30));
        drop(g2);

        let waited = waiter.join().expect("waiter thread");
        assert!(
            waited >= Duration::from_millis(50) && waited < Duration::from_secs(2),
            "wait_zero should wake promptly after last guard drops, waited {waited:?}"
        );
    }

    #[tokio::test]
    async fn shutdown_waits_for_in_flight_read_before_releasing_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("reader_drain.db");
        let store = CustomDbStore::open(&db_path).expect("open custom db");

        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let reader_store = store.clone();
        let reader_handle = tokio::spawn(async move {
            reader_store
                .read_timed(move |_engine| {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Ok(())
                })
                .await
        });

        // Wait until the blocking reader is actively holding `Arc<Engine>`.
        entered_rx.await.expect("reader entered");

        let shutdown_store = store.clone();
        let shutdown_handle = tokio::spawn(async move {
            shutdown_store.shutdown().await;
        });

        // Shutdown must still be waiting while the reader holds `Arc<Engine>`.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown must not complete while an in-flight reader still holds Arc<Engine>"
        );

        // Release the reader; shutdown should now finish and the lock must be immediately free.
        release_tx.send(()).expect("release reader");
        reader_handle.await.expect("reader join").0.expect("reader ok");
        shutdown_handle.await.expect("shutdown join");

        let reopened =
            CustomDbStore::open(&db_path).expect("reopen immediately after shutdown must succeed");
        reopened.shutdown().await;
    }
}
