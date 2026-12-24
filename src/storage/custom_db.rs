use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use db_engine::Engine;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::models::{Conversation, Message, Session, User};
use crate::storage::{StorageError, StorageResult};

const USERS_INDEX_KEY: &str = "users:index";
const SESSIONS_INDEX_KEY: &str = "sessions:index";
const CONVS_INDEX_KEY: &str = "convs:index";

/// Mirrored storage adapter built directly on `whuang602/database` (`db-engine`).
///
/// `db-engine` is an append-only key-value engine with a single-writer model and
/// blocking `sync_data` disk I/O, so all operations run inside `spawn_blocking`
/// serialized through a shared `Mutex<Engine>`.
#[derive(Debug, Clone)]
pub struct CustomDbStore {
    engine: Arc<Mutex<Engine>>,
    path: PathBuf,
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
        let engine = Engine::open(&path).map_err(|e| StorageError::CustomDb(e.to_string()))?;
        Ok(Self {
            engine: Arc::new(Mutex::new(engine)),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_size_bytes(&self) -> Option<u64> {
        std::fs::metadata(&self.path).ok().map(|m| m.len())
    }

    async fn with_engine<F, R>(&self, f: F) -> StorageResult<R>
    where
        F: FnOnce(&mut Engine) -> StorageResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let engine = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || {
            let mut guard = engine
                .lock()
                .map_err(|_| StorageError::CustomDb("db-engine mutex poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| StorageError::Join(e.to_string()))?
    }

    pub async fn put_user(&self, user: User) -> StorageResult<()> {
        self.with_engine(move |engine| {
            put_json(engine, &user_key(user.id), &user)?;
            set_bytes(
                engine,
                &user_by_name_key(&user.username),
                user.id.to_string().as_bytes(),
            )?;
            append_unique(engine, USERS_INDEX_KEY, user.id)?;
            Ok(())
        })
        .await
    }

    pub async fn get_user_by_id(&self, id: Uuid) -> StorageResult<Option<User>> {
        self.with_engine(move |engine| get_json(engine, &user_key(id)))
            .await
    }

    pub async fn get_user_by_username(&self, username: String) -> StorageResult<Option<User>> {
        self.with_engine(move |engine| {
            let Some(raw_id) = get_bytes(engine, &user_by_name_key(&username))? else {
                return Ok(None);
            };
            let id_str = std::str::from_utf8(&raw_id)
                .map_err(|e| StorageError::CustomDb(format!("invalid UTF-8 user id: {e}")))?;
            let id = Uuid::parse_str(id_str)
                .map_err(|e| StorageError::CustomDb(format!("invalid UUID '{id_str}': {e}")))?;
            get_json(engine, &user_key(id))
        })
        .await
    }

    pub async fn list_users(&self) -> StorageResult<Vec<User>> {
        self.with_engine(move |engine| {
            let ids: Vec<Uuid> = get_json(engine, USERS_INDEX_KEY)?.unwrap_or_default();
            let mut users = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(user) = get_json::<User>(engine, &user_key(id))? {
                    users.push(user);
                }
            }
            users.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            Ok(users)
        })
        .await
    }

    pub async fn put_session(&self, session: Session) -> StorageResult<()> {
        self.with_engine(move |engine| {
            put_json(engine, &session_key(&session.token), &session)?;
            append_unique(engine, SESSIONS_INDEX_KEY, session.token)?;
            Ok(())
        })
        .await
    }

    pub async fn get_session(&self, token: String) -> StorageResult<Option<Session>> {
        self.with_engine(move |engine| get_json(engine, &session_key(&token)))
            .await
    }

    pub async fn delete_session(&self, token: String) -> StorageResult<()> {
        self.with_engine(move |engine| {
            engine
                .delete(session_key(&token).as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
            remove_item(engine, SESSIONS_INDEX_KEY, &token)?;
            Ok(())
        })
        .await
    }

    pub async fn list_sessions(&self) -> StorageResult<Vec<Session>> {
        self.with_engine(move |engine| {
            let tokens: Vec<String> = get_json(engine, SESSIONS_INDEX_KEY)?.unwrap_or_default();
            let mut sessions = Vec::with_capacity(tokens.len());
            for token in tokens {
                if let Some(session) = get_json::<Session>(engine, &session_key(&token))? {
                    sessions.push(session);
                }
            }
            sessions.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.token.cmp(&b.token)));
            Ok(sessions)
        })
        .await
    }

    pub async fn put_conversation(&self, mut conv: Conversation) -> StorageResult<()> {
        conv.members.sort();
        self.with_engine(move |engine| {
            put_json(engine, &conv_key(conv.id), &conv)?;
            if let Some(ref direct_key) = conv.direct_key {
                set_bytes(
                    engine,
                    &conv_direct_key(direct_key),
                    conv.id.to_string().as_bytes(),
                )?;
            }
            append_unique(engine, CONVS_INDEX_KEY, conv.id)?;
            for &member_id in &conv.members {
                append_unique(engine, &user_convs_key(member_id), conv.id)?;
            }
            Ok(())
        })
        .await
    }

    pub async fn get_conversation(&self, id: Uuid) -> StorageResult<Option<Conversation>> {
        self.with_engine(move |engine| get_json(engine, &conv_key(id)))
            .await
    }

    pub async fn list_user_conversations(&self, user_id: Uuid) -> StorageResult<Vec<Conversation>> {
        self.with_engine(move |engine| {
            let conv_ids: Vec<Uuid> =
                get_json(engine, &user_convs_key(user_id))?.unwrap_or_default();
            let mut convs = Vec::with_capacity(conv_ids.len());
            for conv_id in conv_ids {
                if let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? {
                    convs.push(conv);
                }
            }
            convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            Ok(convs)
        })
        .await
    }

    pub async fn list_all_conversations(&self) -> StorageResult<Vec<Conversation>> {
        self.with_engine(move |engine| {
            let conv_ids: Vec<Uuid> = get_json(engine, CONVS_INDEX_KEY)?.unwrap_or_default();
            let mut convs = Vec::with_capacity(conv_ids.len());
            for conv_id in conv_ids {
                if let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? {
                    convs.push(conv);
                }
            }
            convs.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            Ok(convs)
        })
        .await
    }

    pub async fn put_message(&self, msg: Message) -> StorageResult<()> {
        self.with_engine(move |engine| {
            put_json(engine, &msg_key(msg.id), &msg)?;
            set_bytes(
                engine,
                &conv_msg_key(msg.conversation_id, msg.seq),
                msg.id.to_string().as_bytes(),
            )?;

            if let Some(mut conv) = get_json::<Conversation>(engine, &conv_key(msg.conversation_id))?
                && msg.seq > conv.last_seq
            {
                conv.last_seq = msg.seq;
                put_json(engine, &conv_key(conv.id), &conv)?;
            }

            if let Some(recipient_id) = msg.recipient_id
                && msg.delivered_at.is_none()
            {
                append_unique(engine, &user_undelivered_key(recipient_id), msg.id)?;
            }

            Ok(())
        })
        .await
    }

    pub async fn get_message(&self, id: Uuid) -> StorageResult<Option<Message>> {
        self.with_engine(move |engine| get_json(engine, &msg_key(id)))
            .await
    }

    pub async fn list_messages(
        &self,
        conversation_id: Uuid,
        after_seq: i64,
        limit: usize,
    ) -> StorageResult<Vec<Message>> {
        self.with_engine(move |engine| {
            let Some(conv) = get_json::<Conversation>(engine, &conv_key(conversation_id))? else {
                return Ok(Vec::new());
            };
            let start_seq = after_seq.max(0).saturating_add(1);
            let mut messages = Vec::new();
            for seq in start_seq..=conv.last_seq {
                if messages.len() >= limit {
                    break;
                }
                if let Some(raw_id) = get_bytes(engine, &conv_msg_key(conversation_id, seq))? {
                    let id_str = std::str::from_utf8(&raw_id).map_err(|e| {
                        StorageError::CustomDb(format!("invalid UTF-8 msg id: {e}"))
                    })?;
                    let msg_id = Uuid::parse_str(id_str).map_err(|e| {
                        StorageError::CustomDb(format!("invalid msg UUID '{id_str}': {e}"))
                    })?;
                    if let Some(msg) = get_json::<Message>(engine, &msg_key(msg_id))? {
                        messages.push(msg);
                    }
                }
            }
            Ok(messages)
        })
        .await
    }

    pub async fn list_all_messages(&self) -> StorageResult<Vec<Message>> {
        self.with_engine(move |engine| {
            let conv_ids: Vec<Uuid> = get_json(engine, CONVS_INDEX_KEY)?.unwrap_or_default();
            let mut messages = Vec::new();
            for conv_id in conv_ids {
                let Some(conv) = get_json::<Conversation>(engine, &conv_key(conv_id))? else {
                    continue;
                };
                for seq in 1..=conv.last_seq {
                    if let Some(raw_id) = get_bytes(engine, &conv_msg_key(conv_id, seq))? {
                        let id_str = std::str::from_utf8(&raw_id).map_err(|e| {
                            StorageError::CustomDb(format!("invalid UTF-8 msg id: {e}"))
                        })?;
                        let msg_id = Uuid::parse_str(id_str).map_err(|e| {
                            StorageError::CustomDb(format!("invalid msg UUID '{id_str}': {e}"))
                        })?;
                        if let Some(msg) = get_json::<Message>(engine, &msg_key(msg_id))? {
                            messages.push(msg);
                        }
                    }
                }
            }
            messages.sort_by(|a, b| {
                a.conversation_id
                    .cmp(&b.conversation_id)
                    .then(a.seq.cmp(&b.seq))
            });
            Ok(messages)
        })
        .await
    }

    pub async fn list_undelivered_messages(&self, recipient_id: Uuid) -> StorageResult<Vec<Message>> {
        self.with_engine(move |engine| {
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
        })
        .await
    }

    pub async fn mark_message_delivered(
        &self,
        message_id: Uuid,
        delivered_at: DateTime<Utc>,
    ) -> StorageResult<Option<Message>> {
        self.with_engine(move |engine| {
            let Some(mut msg) = get_json::<Message>(engine, &msg_key(message_id))? else {
                return Ok(None);
            };
            if msg.delivered_at.is_none() {
                msg.delivered_at = Some(delivered_at);
                put_json(engine, &msg_key(msg.id), &msg)?;
            }
            if let Some(recipient_id) = msg.recipient_id {
                remove_item(engine, &user_undelivered_key(recipient_id), &msg.id)?;
            }
            Ok(Some(msg))
        })
        .await
    }

    /// Directly overwrite or delete a raw key — useful in tests for simulating
    /// drift/corruption to verify the mirrored validator catches discrepancies.
    pub async fn debug_delete_raw_key(&self, key: String) -> StorageResult<()> {
        self.with_engine(move |engine| {
            engine
                .delete(key.as_bytes())
                .map_err(|e| StorageError::CustomDb(e.to_string()))?;
            Ok(())
        })
        .await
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

fn user_undelivered_key(user_id: Uuid) -> String {
    format!("user_undelivered:{user_id}")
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
