mod keys;
/// Synchronous domain operations against `db-engine` v0.2.
///
/// Write operations run exclusively on the FIFO worker thread and commit via atomic
/// single-frame `WriteBatch` calls; read operations run concurrently against the
/// shared `&Engine` handle via `spawn_blocking`.
pub(crate) mod ops;

use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use db_engine::{
    CompactionReport, Engine, Error as EngineError, OpenOptions, Stats, WriteBatch,
};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

use crate::models::{
    Attachment, AttachmentMeta, Conversation, ConversationKeyEnvelope, ConversationSummary,
    MemberVisibility, Message, ReadCursor, Session, User, UserCredentials, UserDevice,
    UserE2eeBundle, UserIdentity, UserKeyBackup, UserKeyBackupMeta,
};
use crate::storage::{AttachmentAccess, StorageError, StorageResult};

use keys::*;

const BACKFILL_STATE_KEY: &str = "meta:backfill_state";
const AUTH_V4_MIGRATED_KEY: &str = "meta:auth_v4_migrated";
const SESSION_V7_MIGRATED_KEY: &str = "meta:session_v7_migrated";
const BODY_V8_MIGRATED_KEY: &str = "meta:body_v8_migrated";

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

/// Maximum number of queued `MirrorWrite` operations coalesced into a single
/// `db-engine` `WriteBatch` (and single `sync_data()` fsync) by opportunistic group commit.
const MAX_GROUP_COMMIT_OPS: usize = 64;
/// Byte ceiling for coalescing queued `MirrorWrite` operations into one group commit
/// so multi-MiB attachments commit promptly without stalling small writes.
const MAX_GROUP_COMMIT_BYTES: usize = 1024 * 1024;

enum Command {
    /// A mirrored write eligible for opportunistic group-commit batching.
    Write(Box<MirrorWrite>, oneshot::Sender<Timed<()>>),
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
        min_e2ee_epoch: i32,
    },
    PutMemberVisibility(MemberVisibility),
    RemoveConversationMember {
        conversation: Conversation,
        removed_user_id: Uuid,
        purged_envelopes: Vec<(i32, Uuid)>,
    },
    PutMessage(Message),
    MarkDelivered {
        message_id: Uuid,
        delivered_at: OffsetDateTime,
    },
    MarkDeliveredBatch(Vec<(Uuid, OffsetDateTime)>),
    PutReadCursor(ReadCursor),
    PutAttachment(Attachment),
    ReencryptMessage {
        message_id: Uuid,
        new_body: String,
    },
    ReencryptAttachment {
        attachment_id: Uuid,
        new_data: Vec<u8>,
    },
    DeleteOrphanMessage {
        message_id: Uuid,
    },
    DeleteOrphanAttachment {
        attachment_id: Uuid,
    },
    PutUserIdentity {
        identity: UserIdentity,
        revoked_devices: Vec<UserDevice>,
        evicted_device_ids: Vec<Uuid>,
        delete_backup: bool,
    },
    PutUserDevice {
        device: UserDevice,
        evicted_device_ids: Vec<Uuid>,
    },
    PutConversationE2eeEpoch {
        conversation: Conversation,
        envelopes: Vec<ConversationKeyEnvelope>,
    },
    PutConversationE2eeEnvelopes(Vec<ConversationKeyEnvelope>),
    DeleteConversationE2eeEnvelopes(Vec<(Uuid, i32, Uuid)>),
    PutUserKeyBackup(UserKeyBackup),
    DeleteUserKeyBackup(Uuid),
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
                min_e2ee_epoch,
            } => f
                .debug_struct("AddConversationMember")
                .field("conversation", conversation)
                .field("added_user_id", added_user_id)
                .field("visible_from_seq", visible_from_seq)
                .field("min_e2ee_epoch", min_e2ee_epoch)
                .finish(),
            MirrorWrite::PutMemberVisibility(vis) => {
                f.debug_tuple("PutMemberVisibility").field(vis).finish()
            }
            MirrorWrite::RemoveConversationMember {
                conversation,
                removed_user_id,
                purged_envelopes,
            } => f
                .debug_struct("RemoveConversationMember")
                .field("conversation", conversation)
                .field("removed_user_id", removed_user_id)
                .field("purged_envelopes_count", &purged_envelopes.len())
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
            MirrorWrite::MarkDeliveredBatch(updates) => f
                .debug_struct("MarkDeliveredBatch")
                .field("count", &updates.len())
                .finish(),
            MirrorWrite::PutReadCursor(cursor) => {
                f.debug_tuple("PutReadCursor").field(cursor).finish()
            }
            MirrorWrite::PutAttachment(att) => f
                .debug_struct("PutAttachment")
                .field("meta", &att.meta)
                .field("bytes", &att.data.len())
                .finish(),
            MirrorWrite::ReencryptMessage {
                message_id,
                new_body,
            } => f
                .debug_struct("ReencryptMessage")
                .field("message_id", message_id)
                .field("body_bytes", &new_body.len())
                .finish(),
            MirrorWrite::ReencryptAttachment {
                attachment_id,
                new_data,
            } => f
                .debug_struct("ReencryptAttachment")
                .field("attachment_id", attachment_id)
                .field("bytes", &new_data.len())
                .finish(),
            MirrorWrite::DeleteOrphanMessage { message_id } => f
                .debug_struct("DeleteOrphanMessage")
                .field("message_id", message_id)
                .finish(),
            MirrorWrite::DeleteOrphanAttachment { attachment_id } => f
                .debug_struct("DeleteOrphanAttachment")
                .field("attachment_id", attachment_id)
                .finish(),
            MirrorWrite::PutUserIdentity {
                identity,
                revoked_devices,
                evicted_device_ids,
                delete_backup,
            } => f
                .debug_struct("PutUserIdentity")
                .field("user_id", &identity.user_id)
                .field("revoked_devices_count", &revoked_devices.len())
                .field("evicted_devices_count", &evicted_device_ids.len())
                .field("delete_backup", delete_backup)
                .finish(),
            MirrorWrite::PutUserDevice {
                device,
                evicted_device_ids,
            } => f
                .debug_struct("PutUserDevice")
                .field("device", device)
                .field("evicted_devices_count", &evicted_device_ids.len())
                .finish(),
            MirrorWrite::PutConversationE2eeEpoch {
                conversation,
                envelopes,
            } => f
                .debug_struct("PutConversationE2eeEpoch")
                .field("conversation_id", &conversation.id)
                .field("epoch", &conversation.current_e2ee_epoch)
                .field("envelopes_count", &envelopes.len())
                .finish(),
            MirrorWrite::PutConversationE2eeEnvelopes(envelopes) => f
                .debug_struct("PutConversationE2eeEnvelopes")
                .field("count", &envelopes.len())
                .finish(),
            MirrorWrite::DeleteConversationE2eeEnvelopes(envelopes) => f
                .debug_struct("DeleteConversationE2eeEnvelopes")
                .field("count", &envelopes.len())
                .finish(),
            MirrorWrite::PutUserKeyBackup(backup) => {
                f.debug_tuple("PutUserKeyBackup").field(backup).finish()
            }
            MirrorWrite::DeleteUserKeyBackup(user_id) => {
                f.debug_tuple("DeleteUserKeyBackup").field(user_id).finish()
            }
        }
    }
}

impl MirrorWrite {
    fn is_group_eligible(&self) -> bool {
        !matches!(
            self,
            MirrorWrite::DeleteOrphanMessage { .. }
                | MirrorWrite::DeleteOrphanAttachment { .. }
                | MirrorWrite::PutUserIdentity { .. }
                | MirrorWrite::PutUserDevice { .. }
                | MirrorWrite::PutConversationE2eeEpoch { .. }
                | MirrorWrite::PutConversationE2eeEnvelopes(_)
                | MirrorWrite::DeleteConversationE2eeEnvelopes(_)
                | MirrorWrite::PutUserKeyBackup(_)
                | MirrorWrite::DeleteUserKeyBackup(_)
        )
    }

    fn estimated_bytes(&self) -> usize {
        match self {
            MirrorWrite::PutAttachment(att) => att.data.len() + 256,
            MirrorWrite::ReencryptAttachment { new_data, .. } => new_data.len() + 64,
            MirrorWrite::PutMessage(msg) => msg.body.len() + 512,
            MirrorWrite::ReencryptMessage { new_body, .. } => new_body.len() + 256,
            MirrorWrite::MarkDeliveredBatch(updates) => updates.len().saturating_mul(256).max(256),
            _ => 512,
        }
    }

    fn apply_to_op(self, op: &mut OpBatch<'_, '_>) -> StorageResult<Option<StorageError>> {
        match self {
            MirrorWrite::PutUser(user) => ops::put_user(op, &user).map(|()| None),
            MirrorWrite::PutUserCredentials(creds) => {
                ops::put_user_credentials(op, &creds).map(|()| None)
            }
            MirrorWrite::ChangePassword {
                user_id,
                password_hash,
                deleted_tokens,
                new_session,
            } => ops::change_password(
                op,
                user_id,
                &password_hash,
                &deleted_tokens,
                new_session.as_ref(),
            )
            .map(|()| None),
            MirrorWrite::PutSession(session) => ops::put_session(op, &session).map(|()| None),
            MirrorWrite::DeleteSession(token) => ops::delete_session(op, &token).map(|()| None),
            MirrorWrite::DeleteSessions(tokens) => ops::delete_sessions(op, &tokens).map(|()| None),
            MirrorWrite::TouchSession {
                token,
                last_seen_at,
            } => ops::touch_session(op, &token, last_seen_at).map(|_| None),
            MirrorWrite::PutConversation(conv) => ops::put_conversation(op, conv).map(|()| None),
            MirrorWrite::AddConversationMember {
                conversation,
                added_user_id,
                visible_from_seq,
                min_e2ee_epoch,
            } => ops::add_conversation_member(
                op,
                conversation,
                added_user_id,
                visible_from_seq,
                min_e2ee_epoch,
            )
            .map(|()| None),
            MirrorWrite::PutMemberVisibility(vis) => {
                ops::put_member_visibility(op, vis).map(|()| None)
            }
            MirrorWrite::RemoveConversationMember {
                conversation,
                removed_user_id,
                purged_envelopes,
            } => ops::remove_conversation_member(
                op,
                conversation,
                removed_user_id,
                &purged_envelopes,
            )
            .map(|()| None),
            MirrorWrite::PutMessage(msg) => ops::put_message(op, msg).map(|()| None),
            MirrorWrite::MarkDelivered {
                message_id,
                delivered_at,
            } => ops::mark_message_delivered(op, message_id, delivered_at).map(|_| None),
            MirrorWrite::MarkDeliveredBatch(updates) => {
                let missing = ops::mark_messages_delivered_batch(op, &updates)?;
                if missing.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(StorageError::NotFound(format!(
                        "{} message(s) not found in custom db (first: '{}')",
                        missing.len(),
                        missing[0]
                    ))))
                }
            }
            MirrorWrite::PutReadCursor(cursor) => ops::put_read_cursor(op, cursor).map(|()| None),
            MirrorWrite::PutAttachment(att) => ops::put_attachment(op, att).map(|()| None),
            MirrorWrite::ReencryptMessage {
                message_id,
                new_body,
            } => ops::update_message_body(op, message_id, &new_body).map(|()| None),
            MirrorWrite::ReencryptAttachment {
                attachment_id,
                new_data,
            } => ops::update_attachment_data(op, attachment_id, new_data).map(|()| None),
            MirrorWrite::DeleteOrphanMessage { .. }
            | MirrorWrite::DeleteOrphanAttachment { .. }
            | MirrorWrite::PutUserIdentity { .. }
            | MirrorWrite::PutUserDevice { .. }
            | MirrorWrite::PutConversationE2eeEpoch { .. }
            | MirrorWrite::PutConversationE2eeEnvelopes(_)
            | MirrorWrite::DeleteConversationE2eeEnvelopes(_)
            | MirrorWrite::PutUserKeyBackup(_)
            | MirrorWrite::DeleteUserKeyBackup(_) => {
                unreachable!("non-group-eligible writes must be executed via apply_direct")
            }
        }
    }

    fn apply_direct(self, engine: &Engine) -> StorageResult<()> {
        match self {
            MirrorWrite::DeleteOrphanMessage { message_id } => {
                ops::delete_orphan_message(engine, message_id)
            }
            MirrorWrite::DeleteOrphanAttachment { attachment_id } => {
                ops::delete_orphan_attachment(engine, attachment_id)
            }
            MirrorWrite::PutUserIdentity {
                identity,
                revoked_devices,
                evicted_device_ids,
                delete_backup,
            } => ops::put_user_identity(
                engine,
                &identity,
                &revoked_devices,
                &evicted_device_ids,
                delete_backup,
            ),
            MirrorWrite::PutUserDevice {
                device,
                evicted_device_ids,
            } => ops::put_user_device(engine, &device, &evicted_device_ids),
            MirrorWrite::PutConversationE2eeEpoch {
                conversation,
                envelopes,
            } => ops::put_conversation_e2ee_epoch(engine, conversation, &envelopes),
            MirrorWrite::PutConversationE2eeEnvelopes(envelopes) => {
                ops::put_conversation_e2ee_envelopes(engine, &envelopes)
            }
            MirrorWrite::DeleteConversationE2eeEnvelopes(envelopes) => {
                ops::delete_conversation_e2ee_envelopes(engine, &envelopes)
            }
            MirrorWrite::PutUserKeyBackup(backup) => ops::put_user_key_backup(engine, &backup),
            MirrorWrite::DeleteUserKeyBackup(user_id) => ops::delete_user_key_backup(engine, user_id),
            other => {
                let mut group = GroupCommitBatch::new(engine);
                let mut op = group.begin_op();
                let partial_err = other.apply_to_op(&mut op)?;
                let local = op.into_local();
                group.absorb(local);
                group.commit()?;
                match partial_err {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            }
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
        ops::migrate_legacy_unread_index_if_needed(&engine)?;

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
        let (reply_tx, rx) = oneshot::channel();
        let cmd = Command::Write(Box::new(write), reply_tx);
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

    /// Returns `true` if the one-time v8 plaintext-prefix escape migration marker
    /// (`meta:body_v8_migrated`) has already been recorded in `db-engine`.
    pub async fn is_body_v8_migrated(&self) -> StorageResult<bool> {
        self.read(|engine| Ok(engine.contains_key(BODY_V8_MIGRATED_KEY.as_bytes())))
            .await
    }

    /// Idempotently mirrors migration `0008_escape_pre_v2_plaintext_prefixes.sql` once
    /// (gated on `meta:body_v8_migrated`), updating any pre-v8 `msg:{id}` record in
    /// `db-engine` whose unescaped body matches `pg_body.strip_prefix("raw:v1:")`.
    pub async fn sync_escaped_bodies_for_migration_v8(
        &self,
        pg_escaped_bodies: Vec<(Uuid, String)>,
    ) -> StorageResult<usize> {
        self.exec_write(move |engine| {
            ops::sync_escaped_bodies_for_migration_v8(engine, &pg_escaped_bodies)
        })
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
    /// visibility cutoffs (`conv_member_visible_from`, `conv_member_min_e2ee_epoch`),
    /// read cursor, and unread index.
    pub async fn add_conversation_member(
        &self,
        conversation: Conversation,
        added_user_id: Uuid,
        visible_from_seq: i64,
        min_e2ee_epoch: i32,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::AddConversationMember {
            conversation,
            added_user_id,
            visible_from_seq,
            min_e2ee_epoch,
        })
        .await
    }

    /// Persists a member's `visible_from_seq` and `min_e2ee_epoch` cutoffs (used during startup backfill).
    pub async fn put_member_visibility(&self, vis: MemberVisibility) -> StorageResult<()> {
        self.write(MirrorWrite::PutMemberVisibility(vis)).await
    }

    /// Updates a conversation after removing a member and cleans up their secondary
    /// indexes (`user_convs`, `read_cursor`, `conv_member_visible_from`,
    /// `conv_member_min_e2ee_epoch`, `conv_unread_seqs`, and purged E2EE envelopes).
    pub async fn remove_conversation_member(
        &self,
        conversation: Conversation,
        removed_user_id: Uuid,
        purged_envelopes: Vec<(i32, Uuid)>,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::RemoveConversationMember {
            conversation,
            removed_user_id,
            purged_envelopes,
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
        self.exec_write(move |engine| {
            ops::mark_message_delivered_direct(engine, message_id, delivered_at)
        })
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

    pub async fn list_unrotated_message_ids(&self, active_prefix: String) -> StorageResult<Vec<Uuid>> {
        self.read(move |engine| ops::list_unrotated_message_ids(engine, &active_prefix))
            .await
    }

    pub async fn list_unrotated_attachment_ids(
        &self,
        active_prefix: Vec<u8>,
    ) -> StorageResult<Vec<Uuid>> {
        self.read(move |engine| ops::list_unrotated_attachment_ids(engine, &active_prefix))
            .await
    }

    // ---- E2EE Identities, Devices, Envelopes, and Backups ----

    pub async fn put_user_identity(
        &self,
        identity: UserIdentity,
        revoked_devices: Vec<UserDevice>,
        delete_backup: bool,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::PutUserIdentity {
            identity,
            revoked_devices,
            evicted_device_ids: Vec::new(),
            delete_backup,
        })
        .await
    }

    pub async fn get_user_identity(&self, user_id: Uuid) -> StorageResult<Option<UserIdentity>> {
        self.read(move |engine| ops::get_user_identity(engine, user_id))
            .await
    }

    pub async fn list_all_user_identities(&self) -> StorageResult<Vec<UserIdentity>> {
        self.read(ops::list_all_user_identities).await
    }

    pub async fn put_user_device(&self, device: UserDevice) -> StorageResult<()> {
        self.write(MirrorWrite::PutUserDevice {
            device,
            evicted_device_ids: Vec::new(),
        })
        .await
    }

    pub async fn get_user_device(&self, device_id: Uuid) -> StorageResult<Option<UserDevice>> {
        self.read(move |engine| ops::get_user_device(engine, device_id))
            .await
    }

    pub async fn list_user_devices(
        &self,
        user_id: Uuid,
        include_revoked: bool,
    ) -> StorageResult<Vec<UserDevice>> {
        self.read(move |engine| ops::list_user_devices(engine, user_id, include_revoked))
            .await
    }

    pub async fn list_users_e2ee_bundles(
        &self,
        user_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<UserE2eeBundle>> {
        self.read(move |engine| ops::list_users_e2ee_bundles(engine, &user_ids))
            .await
    }

    pub async fn list_all_user_devices(&self) -> StorageResult<Vec<UserDevice>> {
        self.read(ops::list_all_user_devices).await
    }

    /// Returns the raw `e2ee_dev_by_id:{device_id}` secondary index target user ID for each device.
    pub async fn verify_e2ee_device_by_id_index(
        &self,
        device_ids: Vec<Uuid>,
    ) -> StorageResult<Vec<Option<Uuid>>> {
        self.read(move |engine| {
            device_ids
                .iter()
                .map(|&id| get_uuid(engine, e2ee_dev_by_id_key(id).as_bytes()))
                .collect()
        })
        .await
    }

    pub async fn list_all_e2ee_dev_by_id_keys(&self) -> StorageResult<Vec<Uuid>> {
        self.read(ops::list_all_e2ee_dev_by_id_keys).await
    }

    pub async fn put_conversation_e2ee_epoch(
        &self,
        conversation: Conversation,
        envelopes: Vec<ConversationKeyEnvelope>,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::PutConversationE2eeEpoch {
            conversation,
            envelopes,
        })
        .await
    }

    pub async fn put_conversation_e2ee_envelopes(
        &self,
        envelopes: Vec<ConversationKeyEnvelope>,
    ) -> StorageResult<()> {
        self.write(MirrorWrite::PutConversationE2eeEnvelopes(envelopes))
            .await
    }

    pub async fn list_conversation_e2ee_envelopes_for_device(
        &self,
        conversation_id: Uuid,
        actor_id: Uuid,
        target_device_id: Uuid,
        after_epoch: i32,
        limit: usize,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        self.read(move |engine| {
            ops::list_conversation_e2ee_envelopes_for_device(
                engine,
                conversation_id,
                actor_id,
                target_device_id,
                after_epoch,
                limit,
            )
        })
        .await
    }

    pub async fn list_all_conversation_e2ee_envelopes(
        &self,
    ) -> StorageResult<Vec<ConversationKeyEnvelope>> {
        self.read(ops::list_all_conversation_e2ee_envelopes).await
    }

    pub async fn put_user_key_backup(&self, backup: UserKeyBackup) -> StorageResult<()> {
        self.write(MirrorWrite::PutUserKeyBackup(backup)).await
    }

    pub async fn delete_user_key_backup(&self, user_id: Uuid) -> StorageResult<()> {
        self.write(MirrorWrite::DeleteUserKeyBackup(user_id)).await
    }

    pub async fn get_user_key_backup(&self, user_id: Uuid) -> StorageResult<Option<UserKeyBackup>> {
        self.read(move |engine| ops::get_user_key_backup(engine, user_id))
            .await
    }

    pub async fn list_all_user_key_backup_metas(&self) -> StorageResult<Vec<UserKeyBackupMeta>> {
        self.read(ops::list_all_user_key_backup_metas).await
    }

    pub async fn list_all_e2ee_backup_data_keys(&self) -> StorageResult<Vec<Uuid>> {
        self.read(ops::list_all_e2ee_backup_data_keys).await
    }

    pub async fn purge_all_non_meta_keys(&self) -> StorageResult<usize> {
        self.exec_write(ops::purge_all_non_meta_keys).await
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
    let mut pending_cmd: Option<Command> = None;
    loop {
        let cmd = match pending_cmd.take() {
            Some(c) => c,
            None => match rx.blocking_recv() {
                Some(c) => c,
                None => break,
            },
        };
        match cmd {
            Command::Write(first_write, first_reply) => {
                if !first_write.is_group_eligible() {
                    let started = Instant::now();
                    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (*first_write).apply_direct(&engine)
                    }));
                    let elapsed = started.elapsed();
                    match res {
                        Ok(r) => {
                            let ok = r.is_ok();
                            let _ = first_reply.send((r, elapsed));
                            if ok {
                                maybe_auto_compact(&engine, &compactions, &mut auto_compact);
                            }
                        }
                        Err(_) => {
                            tracing::error!("db-engine direct write panicked; worker continues");
                        }
                    }
                    continue;
                }

                // Opportunistic Group Commit: coalesce any additional queued writes
                // already waiting in the channel (0 µs wait when empty) into ONE single
                // atomic `WriteBatch` and ONE single `sync_data()` fsync, preserving
                // strict FIFO order against Jobs, Compactions, Barriers, and Shutdown.
                let mut total_bytes = first_write.estimated_bytes();
                let mut group = Vec::with_capacity(8);
                group.push((first_write, first_reply));
                while group.len() < MAX_GROUP_COMMIT_OPS && total_bytes < MAX_GROUP_COMMIT_BYTES {
                    match rx.try_recv() {
                        Ok(Command::Write(w, r)) if w.is_group_eligible() => {
                            let w_bytes = w.estimated_bytes();
                            if total_bytes.saturating_add(w_bytes) > MAX_GROUP_COMMIT_BYTES {
                                pending_cmd = Some(Command::Write(w, r));
                                break;
                            }
                            total_bytes = total_bytes.saturating_add(w_bytes);
                            group.push((w, r));
                        }
                        Ok(other) => {
                            pending_cmd = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }

                let started = Instant::now();
                let mut batch = GroupCommitBatch::new(&engine);
                let mut ready_replies = Vec::with_capacity(group.len());
                let mut deferred_err_replies = Vec::new();
                for (write, reply) in group {
                    let op_started = Instant::now();
                    let mut op = batch.begin_op();
                    let staged = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        (*write).apply_to_op(&mut op)
                    }));
                    match staged {
                        Ok(Ok(partial_err)) => {
                            let local = op.into_local();
                            batch.absorb(local);
                            let outcome = match partial_err {
                                Some(err) => Err(err),
                                None => Ok(()),
                            };
                            ready_replies.push((reply, outcome));
                        }
                        Ok(Err(err)) => {
                            deferred_err_replies.push((reply, err, op_started.elapsed()));
                        }
                        Err(_) => {
                            tracing::error!("db-engine write op panicked; worker continues");
                        }
                    }
                }

                if !ready_replies.is_empty() {
                    let commit_res = if batch.is_empty() {
                        Ok(())
                    } else {
                        std::panic::catch_unwind(AssertUnwindSafe(|| batch.commit()))
                            .unwrap_or_else(|_| {
                                tracing::error!("db-engine group commit panicked; worker continues");
                                Err(StorageError::Join("db-engine group commit panicked".into()))
                            })
                    };
                    let elapsed = started.elapsed();
                    match commit_res {
                        Ok(()) => {
                            for (reply, outcome) in ready_replies {
                                let _ = reply.send((outcome, elapsed));
                            }
                            maybe_auto_compact(&engine, &compactions, &mut auto_compact);
                        }
                        Err(err) => {
                            for (reply, _) in ready_replies {
                                let cloned = match &err {
                                    StorageError::CustomDb(inner) => {
                                        StorageError::CustomDb(inner.clone())
                                    }
                                    StorageError::Join(inner) => StorageError::Join(inner.clone()),
                                    other => StorageError::CustomDb(other.to_string()),
                                };
                                let _ = reply.send((Err(cloned), elapsed));
                            }
                        }
                    }
                }
                for (reply, err, op_elapsed) in deferred_err_replies {
                    let _ = reply.send((Err(err), op_elapsed));
                }
            }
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

    #[tokio::test]
    async fn legacy_unread_index_migration_rebuilds_rle_and_removes_legacy_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_unread.db");

        let alice = User {
            id: Uuid::new_v4(),
            username: "mig_alice".into(),
            created_at: crate::models::utc_now_micros(),
        };
        let bob = User {
            id: Uuid::new_v4(),
            username: "mig_bob".into(),
            created_at: crate::models::utc_now_micros(),
        };
        let mut members = vec![alice.id, bob.id];
        members.sort();
        let conv = Conversation {
            id: Uuid::new_v4(),
            kind: crate::models::ConversationKind::Direct,
            direct_key: Some(crate::models::direct_conversation_key(alice.id, bob.id)),
            name: None,
            creator_id: None,
            share_history_with_new_members: false,
            current_e2ee_epoch: 0,
            members,
            last_seq: 3,
            created_at: crate::models::utc_now_micros(),
        };
        let msgs = [
            (1i64, alice.id, Some(bob.id)),
            (2i64, bob.id, Some(alice.id)),
            (3i64, alice.id, Some(bob.id)),
        ]
        .map(|(seq, sender_id, recipient_id)| Message {
            id: Uuid::new_v4(),
            conversation_id: conv.id,
            seq,
            sender_id,
            recipient_id,
            content_type: "text/plain".into(),
            body: format!("msg {seq}"),
            attachment: None,
            created_at: crate::models::utc_now_micros(),
            delivered_at: None,
        });
        let bob_cursor = ReadCursor {
            conversation_id: conv.id,
            user_id: bob.id,
            last_read_seq: 1,
        };

        // Write a pre-RLE database snapshot containing legacy `conv_unread_seqs:` keys
        // and NO `conv_seq_runs:` or `conv_sender_seqs:` entries.
        {
            let engine = Engine::open(&db_path).expect("open raw engine");
            let mut batch = WriteBatch::new();
            batch.set(
                keys::user_key(alice.id).as_bytes(),
                serde_json::to_vec(&alice).unwrap(),
            );
            batch.set(
                keys::user_key(bob.id).as_bytes(),
                serde_json::to_vec(&bob).unwrap(),
            );
            batch.set(
                keys::conv_key(conv.id).as_bytes(),
                serde_json::to_vec(&conv).unwrap(),
            );
            batch.set(
                keys::user_convs_key(alice.id).as_bytes(),
                serde_json::to_vec(&vec![conv.id]).unwrap(),
            );
            batch.set(
                keys::user_convs_key(bob.id).as_bytes(),
                serde_json::to_vec(&vec![conv.id]).unwrap(),
            );
            for m in &msgs {
                batch.set(
                    keys::msg_key(m.id).as_bytes(),
                    serde_json::to_vec(m).unwrap(),
                );
                batch.set(
                    keys::conv_msg_key(conv.id, m.seq).as_bytes(),
                    m.id.to_string().as_bytes(),
                );
            }
            batch.set(
                keys::read_cursor_key(conv.id, bob.id).as_bytes(),
                serde_json::to_vec(&bob_cursor).unwrap(),
            );
            batch.set(
                format!("conv_unread_seqs:{}:{}", conv.id, bob.id).as_bytes(),
                b"[1,3]",
            );
            batch.set(
                format!("conv_unread_seqs:{}:{}", conv.id, alice.id).as_bytes(),
                b"[2]",
            );
            engine.write_batch(&batch).expect("seed legacy db");
        }

        // Opening via CustomDbStore triggers one-time streaming migration.
        let store = CustomDbStore::open(&db_path).expect("open migrated store");
        let (legacy_left, seq_runs_present) = store
            .read_timed(|engine| {
                let legacy_left = engine.keys_with_prefix(b"conv_unread_seqs:").len();
                let seq_runs_present = !engine.keys_with_prefix(b"conv_seq_runs:").is_empty();
                Ok((legacy_left, seq_runs_present))
            })
            .await
            .0
            .unwrap();
        assert_eq!(legacy_left, 0, "legacy conv_unread_seqs keys must be removed");
        assert!(seq_runs_present, "conv_seq_runs must be populated");

        // Bob read seq 1, sent seq 2, and has seq 3 unread from Alice -> unread_count == 1.
        let bob_summaries = store
            .list_user_conversation_summaries(bob.id)
            .await
            .unwrap();
        assert_eq!(bob_summaries.len(), 1);
        assert_eq!(bob_summaries[0].unread_count, 1);

        // Alice read 0, sent seq 1 & 3, and has seq 2 unread from Bob -> unread_count == 1.
        let alice_summaries = store
            .list_user_conversation_summaries(alice.id)
            .await
            .unwrap();
        assert_eq!(alice_summaries.len(), 1);
        assert_eq!(alice_summaries[0].unread_count, 1);

        store.shutdown().await;
    }

    #[test]
    fn group_commit_batch_rmw_visibility_and_error_isolation() {
        use keys::KvReader;

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("group_rmw.db");
        let engine = Engine::open(&db_path).expect("open raw engine");

        let mut group = GroupCommitBatch::new(&engine);

        // Op 1 writes k1 = "v1" and k2 = "v2".
        let mut op1 = group.begin_op();
        op1.set(b"k1".to_vec(), b"v1".to_vec());
        op1.set(b"k2".to_vec(), b"v2".to_vec());
        let local1 = op1.into_local();
        group.absorb(local1);

        // Op 2 reads uncommitted k1 from Op 1, updates k1 -> "v1-updated", and deletes k2.
        let mut op2 = group.begin_op();
        assert_eq!(op2.get_raw(b"k1").unwrap(), Some(b"v1".to_vec()));
        op2.set(b"k1".to_vec(), b"v1-updated".to_vec());
        op2.delete(b"k2".to_vec());
        assert_eq!(op2.get_raw(b"k2").unwrap(), None);
        let local2 = op2.into_local();
        group.absorb(local2);

        // Op 3 mutates k1 and writes k3, then aborts without calling `group.absorb`.
        let mut op3 = group.begin_op();
        op3.set(b"k1".to_vec(), b"corrupted".to_vec());
        op3.set(b"k3".to_vec(), b"leaked".to_vec());
        assert_eq!(op3.get_raw(b"k1").unwrap(), Some(b"corrupted".to_vec()));
        drop(op3);

        group.commit().expect("commit group batch");

        assert_eq!(engine.get(b"k1").unwrap(), Some(b"v1-updated".to_vec()));
        assert_eq!(engine.get(b"k2").unwrap(), None);
        assert_eq!(engine.get(b"k3").unwrap(), None);
    }

    #[tokio::test]
    async fn mark_delivered_batch_partial_missing_commits_healthy_and_preserves_seq_runs_last_seq() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("partial_batch.db");
        let store = CustomDbStore::open(&db_path).expect("open custom db");

        let alice_id = Uuid::new_v4();
        let bob_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let msg = Message {
            id: Uuid::new_v4(),
            conversation_id: conv_id,
            seq: 5,
            sender_id: alice_id,
            recipient_id: Some(bob_id),
            content_type: "text/plain".into(),
            body: "hello".into(),
            attachment: None,
            created_at: crate::models::utc_now_micros(),
            delivered_at: None,
        };

        // Put message before conversation exists -> creates `conv_seq_runs` with max_seq = 5.
        store.put_message(msg.clone()).await.unwrap();

        // Putting conversation with `last_seq = 0` when `conv:{id}` is absent must preserve
        // `last_seq = 5` from `conv_seq_runs`.
        let mut members = vec![alice_id, bob_id];
        members.sort();
        let conv = Conversation {
            id: conv_id,
            kind: crate::models::ConversationKind::Direct,
            direct_key: Some(crate::models::direct_conversation_key(alice_id, bob_id)),
            name: None,
            creator_id: None,
            share_history_with_new_members: false,
            current_e2ee_epoch: 0,
            members,
            last_seq: 0,
            created_at: crate::models::utc_now_micros(),
        };
        store.put_conversation(conv).await.unwrap();
        let stored_conv = store.get_conversation(conv_id).await.unwrap().unwrap();
        assert_eq!(stored_conv.last_seq, 5);

        // Partial missing IDs in MarkDeliveredBatch: healthy message commits AND NotFound is reported.
        let missing_id = Uuid::new_v4();
        let delivered_at = crate::models::utc_now_micros();
        let res = store
            .write(MirrorWrite::MarkDeliveredBatch(vec![
                (msg.id, delivered_at),
                (missing_id, delivered_at),
            ]))
            .await;
        assert!(
            matches!(res, Err(StorageError::NotFound(_))),
            "expected NotFound for missing message id, got {res:?}"
        );

        let updated = store.get_message(msg.id).await.unwrap().unwrap();
        assert_eq!(
            updated.delivered_at,
            Some(delivered_at),
            "healthy message in partial-missing batch must still be committed"
        );
        assert!(
            store.list_undelivered_messages(bob_id).await.unwrap().is_empty(),
            "undelivered queue entry for healthy message must be removed"
        );

        store.shutdown().await;
    }

    #[tokio::test]
    async fn delayed_device_eviction_does_not_clobber_cross_user_reused_device_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cross_user_evict.db");
        let store = CustomDbStore::open(&db_path).expect("open custom db");

        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let reused_dev_id = Uuid::new_v4();
        let alice_new_dev_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let now = crate::models::utc_now_micros();

        // 1. Alice initially owns `reused_dev_id`.
        store
            .put_user_device(UserDevice {
                device_id: reused_dev_id,
                user_id: alice,
                label: "Alice Old".into(),
                sign_pub: "alice-sign".into(),
                dh_pub: "alice-dh".into(),
                root_signature: "alice-sig".into(),
                created_at: now,
                revoked_at: Some(now),
            })
            .await
            .expect("put alice old device");

        // 2. Bob registers the same `reused_dev_id` and receives an envelope BEFORE
        //    Alice's delayed mirror eviction write lands.
        let bob_dev = UserDevice {
            device_id: reused_dev_id,
            user_id: bob,
            label: "Bob Live".into(),
            sign_pub: "bob-sign".into(),
            dh_pub: "bob-dh".into(),
            root_signature: "bob-sig".into(),
            created_at: now,
            revoked_at: None,
        };
        store
            .put_user_device(bob_dev.clone())
            .await
            .expect("put bob reused device");
        store
            .write(MirrorWrite::PutConversationE2eeEnvelopes(vec![
                ConversationKeyEnvelope {
                    conversation_id: conv_id,
                    epoch: 1,
                    target_device_id: reused_dev_id,
                    sender_device_id: reused_dev_id,
                    ephemeral_pub: "eph".into(),
                    wrapped_key: "wrapped".into(),
                    signature: "sig".into(),
                    created_at: now,
                },
            ]))
            .await
            .expect("put bob envelope");

        // 3. Alice's delayed PutUserDevice arrives evicting `reused_dev_id`.
        store
            .write(MirrorWrite::PutUserDevice {
                device: UserDevice {
                    device_id: alice_new_dev_id,
                    user_id: alice,
                    label: "Alice New".into(),
                    sign_pub: "alice-new-sign".into(),
                    dh_pub: "alice-new-dh".into(),
                    root_signature: "alice-new-sig".into(),
                    created_at: now,
                    revoked_at: None,
                },
                evicted_device_ids: vec![reused_dev_id],
            })
            .await
            .expect("put alice new device with delayed eviction");

        // Alice's old device record is gone, while Bob's index, device, and envelope remain intact!
        let alice_devices = store
            .list_user_devices(alice, true)
            .await
            .expect("list alice devices");
        assert_eq!(alice_devices.len(), 1);
        assert_eq!(alice_devices[0].device_id, alice_new_dev_id);

        let looked_up = store
            .get_user_device(reused_dev_id)
            .await
            .expect("get reused device")
            .expect("bob's live device must remain resolvable via e2ee_dev_by_id");
        assert_eq!(looked_up.user_id, bob);
        assert_eq!(looked_up.label, "Bob Live");

        let bob_envelopes = store
            .list_conversation_e2ee_envelopes_for_device(conv_id, bob, reused_dev_id, 0, 10)
            .await
            .expect("list bob envelopes");
        assert_eq!(
            bob_envelopes.len(),
            1,
            "bob's live envelope must not be deleted by alice's PutUserDevice eviction"
        );

        store.shutdown().await;
    }
}
