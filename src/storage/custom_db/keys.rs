use db_engine::{Engine, WriteBatch};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::storage::{StorageError, StorageResult};

pub(super) fn user_key(id: Uuid) -> String {
    format!("user:{id}")
}

pub(super) fn user_by_name_key(username: &str) -> String {
    format!("user_by_name:{username}")
}

pub(super) fn session_key(token: &str) -> String {
    format!("session:{token}")
}

pub(super) fn conv_key(id: Uuid) -> String {
    format!("conv:{id}")
}

pub(super) fn conv_direct_key(direct_key: &str) -> String {
    format!("conv_direct:{direct_key}")
}

pub(super) fn user_convs_key(user_id: Uuid) -> String {
    format!("user_convs:{user_id}")
}

pub(super) fn msg_key(id: Uuid) -> String {
    format!("msg:{id}")
}

pub(super) fn conv_msg_key(conv_id: Uuid, seq: i64) -> String {
    format!("conv_msg:{conv_id}:{seq}")
}

pub(super) fn conv_latest_msg_key(conv_id: Uuid) -> String {
    format!("conv_latest_msg:{conv_id}")
}

pub(super) fn conv_unread_seqs_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("conv_unread_seqs:{conv_id}:{user_id}")
}

pub(super) fn conv_member_visible_from_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("conv_member_visible_from:{conv_id}:{user_id}")
}

pub(super) fn conv_member_min_e2ee_epoch_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("conv_member_min_e2ee_epoch:{conv_id}:{user_id}")
}

pub(super) fn att_msg_max_seq_key(conv_id: Uuid, attachment_id: Uuid) -> String {
    format!("att_msg_max_seq:{conv_id}:{attachment_id}")
}

pub(super) fn user_undelivered_key(user_id: Uuid) -> String {
    format!("user_undelivered:{user_id}")
}

pub(super) fn read_cursor_key(conv_id: Uuid, user_id: Uuid) -> String {
    format!("read_cursor:{conv_id}:{user_id}")
}

pub(super) fn att_meta_key(id: Uuid) -> String {
    format!("att_meta:{id}")
}

pub(super) fn att_data_key(id: Uuid) -> String {
    format!("att_data:{id}")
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
    key: &str,
    value: &T,
) -> StorageResult<()> {
    let bytes = serde_json::to_vec(value)?;
    batch.set(key.as_bytes(), bytes);
    Ok(())
}

pub(super) fn scan_prefix(engine: &Engine, prefix: &[u8]) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
    engine
        .scan_prefix(prefix)
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

pub(super) fn get_bytes(engine: &Engine, key: &str) -> StorageResult<Option<Vec<u8>>> {
    engine
        .get(key.as_bytes())
        .map_err(|e| StorageError::CustomDb(e.to_string()))
}

pub(super) fn get_uuid(engine: &Engine, key: &str) -> StorageResult<Option<Uuid>> {
    let Some(raw) = get_bytes(engine, key)? else {
        return Ok(None);
    };
    let id_str = std::str::from_utf8(&raw)
        .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 id at '{key}': {e}")))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|e| StorageError::CustomDb(format!("invalid UUID at '{key}': {e}")))?;
    Ok(Some(id))
}

pub(super) fn get_json<T: DeserializeOwned>(engine: &Engine, key: &str) -> StorageResult<Option<T>> {
    let Some(bytes) = get_bytes(engine, key)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)?;
    Ok(Some(value))
}

pub(super) fn batch_append_unique<T>(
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

pub(super) fn batch_remove_item<T>(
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

