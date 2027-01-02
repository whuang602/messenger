use std::collections::HashMap;
use std::io::Write as _;
use std::ops::Deref;

use db_engine::{Engine, WriteBatch};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::storage::{StorageError, StorageResult};

/// Fixed-capacity stack buffer for formatting `db-engine` keys without heap
/// allocations on read paths.
pub(super) struct KeyBuf {
    buf: [u8; 128],
    len: usize,
}

impl KeyBuf {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        debug_assert!(end <= self.buf.len());
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    #[inline]
    fn push_uuid(&mut self, id: Uuid) {
        let start = self.len;
        let end = start + 36;
        debug_assert!(end <= self.buf.len());
        let _ = id.as_hyphenated().encode_lower(&mut self.buf[start..end]);
        self.len = end;
    }

    #[inline]
    fn push_i64(&mut self, n: i64) {
        let mut cursor = &mut self.buf[self.len..];
        let before = cursor.len();
        let _ = write!(cursor, "{n}");
        let written = before - cursor.len();
        self.len += written;
    }

    #[inline]
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[inline]
    pub(super) fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl Deref for KeyBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

#[inline]
pub(super) fn user_key(id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"user:");
    k.push_uuid(id);
    k
}

pub(super) fn user_by_name_key(username: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(13 + username.len());
    k.extend_from_slice(b"user_by_name:");
    k.extend_from_slice(username.as_bytes());
    k
}

pub(super) fn session_key(token: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(8 + token.len());
    k.extend_from_slice(b"session:");
    k.extend_from_slice(token.as_bytes());
    k
}

#[inline]
pub(super) fn conv_key(id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv:");
    k.push_uuid(id);
    k
}

pub(super) fn conv_direct_key(direct_key: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(12 + direct_key.len());
    k.extend_from_slice(b"conv_direct:");
    k.extend_from_slice(direct_key.as_bytes());
    k
}

#[inline]
pub(super) fn user_convs_key(user_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"user_convs:");
    k.push_uuid(user_id);
    k
}

#[inline]
pub(super) fn msg_key(id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"msg:");
    k.push_uuid(id);
    k
}

#[inline]
pub(super) fn conv_msg_key(conv_id: Uuid, seq: i64) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_msg:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_i64(seq);
    k
}

#[inline]
pub(super) fn conv_latest_msg_key(conv_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_latest_msg:");
    k.push_uuid(conv_id);
    k
}

#[inline]
pub(super) fn conv_member_min_e2ee_epoch_key(conv_id: Uuid, user_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_member_min_e2ee_epoch:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_uuid(user_id);
    k
}

#[inline]
pub(super) fn conv_seq_runs_key(conv_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_seq_runs:");
    k.push_uuid(conv_id);
    k
}

#[inline]
pub(super) fn conv_sender_seqs_key(conv_id: Uuid, sender_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_sender_seqs:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_uuid(sender_id);
    k
}

#[inline]
pub(super) fn conv_member_visible_from_key(conv_id: Uuid, user_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"conv_member_visible_from:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_uuid(user_id);
    k
}

#[inline]
pub(super) fn att_msg_max_seq_key(conv_id: Uuid, attachment_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"att_msg_max_seq:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_uuid(attachment_id);
    k
}

#[inline]
pub(super) fn user_undelivered_key(user_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"user_undelivered:");
    k.push_uuid(user_id);
    k
}

#[inline]
pub(super) fn read_cursor_key(conv_id: Uuid, user_id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"read_cursor:");
    k.push_uuid(conv_id);
    k.push_bytes(b":");
    k.push_uuid(user_id);
    k
}

#[inline]
pub(super) fn att_meta_key(id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"att_meta:");
    k.push_uuid(id);
    k
}

#[inline]
pub(super) fn att_data_key(id: Uuid) -> KeyBuf {
    let mut k = KeyBuf::new();
    k.push_bytes(b"att_data:");
    k.push_uuid(id);
    k
}

/// Compact run-length-encoded sorted set of inclusive `[start, end]` sequence intervals.
///
/// For contiguous conversation history (`1..=N`), the entire set compresses to a single
/// 2-element tuple `[(1, N)]` (~12 bytes in JSON), making unread tracking O(1) in both
/// conversation length and group size.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct SeqRuns(pub(super) Vec<(i64, i64)>);

impl SeqRuns {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn max_seq(&self) -> Option<i64> {
        self.0.last().map(|&(_, end)| end)
    }

    /// Inserts `seq` into the sorted non-overlapping interval list, coalescing adjacent
    /// intervals. Returns `true` if the set changed.
    pub(super) fn insert(&mut self, seq: i64) -> bool {
        let runs = &mut self.0;
        // Fast path: appending at the end (contiguous or new highest seq).
        if let Some(last) = runs.last_mut() {
            if seq > last.1 {
                if seq == last.1.saturating_add(1) {
                    last.1 = seq;
                } else {
                    runs.push((seq, seq));
                }
                return true;
            }
            if seq >= last.0 {
                return false;
            }
        } else {
            runs.push((seq, seq));
            return true;
        }

        // General case: binary search for the first run with `start > seq`.
        let idx = runs.partition_point(|&(start, _)| start <= seq);
        if idx > 0 && seq <= runs[idx - 1].1 {
            return false; // already contained
        }
        let merge_prev = idx > 0 && runs[idx - 1].1.saturating_add(1) == seq;
        let merge_next = idx < runs.len() && seq.saturating_add(1) == runs[idx].0;
        match (merge_prev, merge_next) {
            (true, true) => {
                runs[idx - 1].1 = runs[idx].1;
                runs.remove(idx);
            }
            (true, false) => {
                runs[idx - 1].1 = seq;
            }
            (false, true) => {
                runs[idx].0 = seq;
            }
            (false, false) => {
                runs.insert(idx, (seq, seq));
            }
        }
        true
    }

    /// Removes `seq` from the interval list, splitting an interval if needed.
    /// Returns `true` if `seq` was present.
    pub(super) fn remove(&mut self, seq: i64) -> bool {
        let runs = &mut self.0;
        let idx = runs.partition_point(|&(_, end)| end < seq);
        if idx >= runs.len() || seq < runs[idx].0 {
            return false;
        }
        let (start, end) = runs[idx];
        if start == end {
            runs.remove(idx);
        } else if seq == start {
            runs[idx].0 = start + 1;
        } else if seq == end {
            runs[idx].1 = end - 1;
        } else {
            runs[idx].1 = seq - 1;
            runs.insert(idx + 1, (seq + 1, end));
        }
        true
    }

    /// Removes all sequence numbers `<= cutoff`. Returns `true` if modified.
    pub(super) fn prune_le(&mut self, cutoff: i64) -> bool {
        let runs = &mut self.0;
        let drop_count = runs.partition_point(|&(_, end)| end <= cutoff);
        let mut changed = false;
        if drop_count > 0 {
            runs.drain(0..drop_count);
            changed = true;
        }
        if let Some(first) = runs.first_mut()
            && first.0 <= cutoff
        {
            first.0 = cutoff.saturating_add(1);
            changed = true;
        }
        changed
    }

    /// Counts how many sequence numbers in this set are strictly greater than `cutoff`.
    pub(super) fn count_gt(&self, cutoff: i64) -> i64 {
        let idx = self.0.partition_point(|&(_, end)| end <= cutoff);
        let mut total = 0i64;
        for &(start, end) in &self.0[idx..] {
            let lo = start.max(cutoff.saturating_add(1));
            if end >= lo {
                total = total.saturating_add(end - lo + 1);
            }
        }
        total
    }
}

/// Read-only view over either a raw `Engine` or an in-progress group-commit overlay.
pub(super) trait KvReader {
    fn get_raw(&self, key: &[u8]) -> StorageResult<Option<Vec<u8>>>;
    fn contains_raw(&self, key: &[u8]) -> bool;
}

impl KvReader for Engine {
    #[inline]
    fn get_raw(&self, key: &[u8]) -> StorageResult<Option<Vec<u8>>> {
        self.get(key)
            .map_err(|e| StorageError::CustomDb(e.to_string()))
    }

    #[inline]
    fn contains_raw(&self, key: &[u8]) -> bool {
        self.contains_key(key)
    }
}

/// Accumulates multiple FIFO-ordered `MirrorWrite` operations into a single deduplicated
/// `WriteBatch` so concurrent writes share ONE `sync_data()` fsync on the worker thread.
pub(super) struct GroupCommitBatch<'a> {
    engine: &'a Engine,
    staged: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> GroupCommitBatch<'a> {
    pub(super) fn new(engine: &'a Engine) -> Self {
        Self {
            engine,
            staged: HashMap::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    /// Begins an isolated per-operation overlay reading through this group commit.
    pub(super) fn begin_op(&self) -> OpBatch<'a, '_> {
        OpBatch {
            group: self,
            local: HashMap::new(),
        }
    }

    /// Merges a succeeded operation's staged mutations into the group commit (zero-copy).
    pub(super) fn absorb(&mut self, local: HashMap<Vec<u8>, Option<Vec<u8>>>) {
        self.staged.extend(local);
    }

    /// Flushes all deduplicated mutations into a single atomic `db-engine` `WriteBatch`.
    pub(super) fn commit(self) -> StorageResult<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        for (key, value) in self.staged {
            match value {
                Some(v) => {
                    batch.set(key, v);
                }
                None => {
                    batch.delete(key);
                }
            }
        }
        commit_batch(self.engine, &batch)
    }
}

/// Isolated write overlay for a single operation inside a [`GroupCommitBatch`].
///
/// If the operation returns `Err`, dropping `OpBatch` discards its local mutations
/// without affecting earlier or later operations in the same group commit.
pub(super) struct OpBatch<'a, 'b> {
    group: &'b GroupCommitBatch<'a>,
    local: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl OpBatch<'_, '_> {
    #[inline]
    pub(super) fn into_local(self) -> HashMap<Vec<u8>, Option<Vec<u8>>> {
        self.local
    }

    #[inline]
    pub(super) fn set(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.local.insert(key, Some(value));
    }

    #[inline]
    pub(super) fn delete(&mut self, key: Vec<u8>) {
        self.local.insert(key, None);
    }

    pub(super) fn put_json<T: Serialize>(&mut self, key: Vec<u8>, value: &T) -> StorageResult<()> {
        let bytes = serde_json::to_vec(value)?;
        self.local.insert(key, Some(bytes));
        Ok(())
    }

    pub(super) fn append_unique<T>(&mut self, key: &[u8], item: T) -> StorageResult<()>
    where
        T: Serialize + DeserializeOwned + PartialEq,
    {
        let mut items: Vec<T> = get_json(self, key)?.unwrap_or_default();
        if !items.contains(&item) {
            items.push(item);
            self.put_json(key.to_vec(), &items)?;
        }
        Ok(())
    }

    pub(super) fn remove_item<T>(&mut self, key: &[u8], target: &T) -> StorageResult<()>
    where
        T: Serialize + DeserializeOwned + PartialEq,
    {
        let mut items: Vec<T> = get_json(self, key)?.unwrap_or_default();
        let orig_len = items.len();
        items.retain(|x| x != target);
        if items.len() != orig_len {
            self.put_json(key.to_vec(), &items)?;
        }
        Ok(())
    }
}

impl KvReader for OpBatch<'_, '_> {
    fn get_raw(&self, key: &[u8]) -> StorageResult<Option<Vec<u8>>> {
        if let Some(entry) = self.local.get(key) {
            return Ok(entry.clone());
        }
        if let Some(entry) = self.group.staged.get(key) {
            return Ok(entry.clone());
        }
        self.group.engine.get_raw(key)
    }

    fn contains_raw(&self, key: &[u8]) -> bool {
        if let Some(entry) = self.local.get(key) {
            return entry.is_some();
        }
        if let Some(entry) = self.group.staged.get(key) {
            return entry.is_some();
        }
        self.group.engine.contains_raw(key)
    }
}

pub(super) fn e2ee_id_key(user_id: Uuid) -> String {
    format!("e2ee_id:{user_id}")
}

pub(super) fn e2ee_dev_key(user_id: Uuid, device_id: Uuid) -> String {
    format!("e2ee_dev:{user_id}:{device_id}")
}

pub(super) fn e2ee_dev_by_id_key(device_id: Uuid) -> String {
    format!("e2ee_dev_by_id:{device_id}")
}

pub(super) fn e2ee_env_key(conversation_id: Uuid, epoch: i32, target_device_id: Uuid) -> String {
    format!("e2ee_env:{conversation_id}:{target_device_id}:{epoch:020}")
}

pub(super) fn e2ee_bak_meta_key(user_id: Uuid) -> String {
    format!("e2ee_bak:{user_id}")
}

pub(super) fn e2ee_bak_data_key(user_id: Uuid) -> String {
    format!("e2ee_bak_data:{user_id}")
}

pub(super) fn commit_batch(engine: &Engine, batch: &WriteBatch) -> StorageResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    engine
        .write_batch(batch)
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

pub(super) fn batch_put_json<T: Serialize>(
    batch: &mut WriteBatch,
    key: &[u8],
    value: &T,
) -> StorageResult<()> {
    let bytes = serde_json::to_vec(value)?;
    batch.set(key, bytes);
    Ok(())
}

pub(super) fn scan_prefix(engine: &Engine, prefix: &[u8]) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
    engine
        .scan_prefix(prefix)
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

pub(super) fn get_bytes<R: KvReader>(store: &R, key: &[u8]) -> StorageResult<Option<Vec<u8>>> {
    store.get_raw(key)
}

pub(super) fn get_uuid<R: KvReader>(store: &R, key: &[u8]) -> StorageResult<Option<Uuid>> {
    let Some(raw) = store.get_raw(key)? else {
        return Ok(None);
    };
    let id_str = std::str::from_utf8(&raw).map_err(|e| {
        StorageError::CustomDb(format!(
            "invalid UTF-8 id at '{}': {e}",
            String::from_utf8_lossy(key)
        ))
    })?;
    let id = Uuid::parse_str(id_str).map_err(|e| {
        StorageError::CustomDb(format!(
            "invalid UUID at '{}': {e}",
            String::from_utf8_lossy(key)
        ))
    })?;
    Ok(Some(id))
}

pub(super) fn get_json<R: KvReader, T: DeserializeOwned>(
    store: &R,
    key: &[u8],
) -> StorageResult<Option<T>> {
    let Some(bytes) = store.get_raw(key)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)?;
    Ok(Some(value))
}

pub(super) fn batch_remove_item<T>(
    engine: &Engine,
    batch: &mut WriteBatch,
    key: &[u8],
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
    use super::SeqRuns;

    #[test]
    fn seq_runs_contiguous_sparse_merge_split_prune_and_count() {
        let mut runs = SeqRuns::default();
        assert_eq!(runs.count_gt(0), 0);

        // Contiguous append stays 1 single interval.
        for s in 1..=100 {
            assert!(runs.insert(s));
        }
        assert_eq!(runs.0, vec![(1, 100)]);
        assert!(!runs.insert(50));
        assert_eq!(runs.count_gt(0), 100);
        assert_eq!(runs.count_gt(40), 60);
        assert_eq!(runs.count_gt(100), 0);

        // Remove middle splits interval.
        assert!(runs.remove(50));
        assert!(!runs.remove(50));
        assert_eq!(runs.0, vec![(1, 49), (51, 100)]);
        assert_eq!(runs.count_gt(49), 50);
        assert_eq!(runs.count_gt(50), 50);
        assert_eq!(runs.count_gt(48), 51);

        // Re-inserting 50 coalesces back to 1 interval.
        assert!(runs.insert(50));
        assert_eq!(runs.0, vec![(1, 100)]);

        // Out-of-order sparse insertions.
        let mut sparse = SeqRuns::default();
        assert!(sparse.insert(10));
        assert!(sparse.insert(3));
        assert!(sparse.insert(5));
        assert!(sparse.insert(4));
        assert_eq!(sparse.0, vec![(3, 5), (10, 10)]);
        assert_eq!(sparse.count_gt(0), 4);
        assert_eq!(sparse.count_gt(4), 2);
        assert!(sparse.prune_le(4));
        assert_eq!(sparse.0, vec![(5, 5), (10, 10)]);
        assert!(sparse.prune_le(10));
        assert!(sparse.is_empty());
    }
}
