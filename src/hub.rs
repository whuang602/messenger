use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use axum::extract::ws::Utf8Bytes;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::models::{Message, ServerWsMessage};

pub type ConnId = u64;
pub const HUB_CHANNEL_CAPACITY: usize = 256;
/// Maximum concurrent WebSocket connections allowed per authenticated user.
pub const MAX_CONCURRENT_WS_PER_USER: usize = 32;
/// Maximum total concurrent WebSocket connections allowed across the server.
pub const MAX_CONCURRENT_WS_GLOBAL: usize = 2048;

/// Pre-serialized WebSocket text frame shared zero-copy across recipients via `Utf8Bytes`.
#[derive(Debug, Clone)]
pub struct EncodedWsFrame {
    pub text: Utf8Bytes,
    /// Present for `ServerWsMessage::Message` frames so sockets can deduplicate
    /// live pushes that raced with offline catch-up without parsing JSON.
    pub message_id: Option<Uuid>,
}

impl EncodedWsFrame {
    pub fn encode(msg: &ServerWsMessage) -> Option<Self> {
        let message_id = match msg {
            ServerWsMessage::Message { message } => Some(message.id),
            _ => None,
        };
        let json = match serde_json::to_string(msg) {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to serialize websocket frame");
                return None;
            }
        };
        Some(Self {
            text: Utf8Bytes::from(json),
            message_id,
        })
    }
}

enum ConnSender {
    Raw(mpsc::Sender<ServerWsMessage>),
    Encoded(mpsc::Sender<EncodedWsFrame>),
}

struct ConnectionEntry {
    session_token: String,
    tx: ConnSender,
    shutdown: watch::Sender<bool>,
}

impl std::fmt::Debug for ConnectionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionEntry")
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

type UserConnections = HashMap<ConnId, ConnectionEntry>;

#[derive(Debug, Default)]
struct HubInner {
    connections: HashMap<Uuid, UserConnections>,
    total_conns: usize,
}

/// Tracks active WebSocket connections per user so the server can deliver messages
/// in real time across one or more connected sessions/tabs.
#[derive(Debug, Default, Clone)]
pub struct ConnectionHub {
    next_conn_id: Arc<AtomicU64>,
    inner: Arc<RwLock<HubInner>>,
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new connection without session-token association.
    ///
    /// Prefer [`Self::try_register_ws_session`] (for live WebSockets) or
    /// [`Self::try_register_with_session`] so connection caps and session revocation
    /// are enforced.
    pub fn register(&self, user_id: Uuid) -> (ConnId, mpsc::Receiver<ServerWsMessage>) {
        let (conn_id, rx, _shutdown_rx) = self.register_with_session(user_id, "");
        (conn_id, rx)
    }

    /// Registers a new connection for `user_id` associated with `session_token` and
    /// returns its unique connection ID, bounded outbound receiver, and shutdown signal.
    ///
    /// Enforces [`MAX_CONCURRENT_WS_PER_USER`] and [`MAX_CONCURRENT_WS_GLOBAL`], returning
    /// `Err` if either limit would be exceeded.
    pub fn try_register_with_session(
        &self,
        user_id: Uuid,
        session_token: impl Into<String>,
    ) -> Result<(ConnId, mpsc::Receiver<ServerWsMessage>, watch::Receiver<bool>), &'static str> {
        let (tx, rx) = mpsc::channel(HUB_CHANNEL_CAPACITY);
        let (conn_id, shutdown_rx) =
            self.try_insert_entry(user_id, session_token.into(), ConnSender::Raw(tx))?;
        Ok((conn_id, rx, shutdown_rx))
    }

    /// Registers a live WebSocket connection receiving pre-serialized zero-copy
    /// [`EncodedWsFrame`]s so broadcasts serialize JSON once regardless of fanout size.
    pub fn try_register_ws_session(
        &self,
        user_id: Uuid,
        session_token: impl Into<String>,
    ) -> Result<(ConnId, mpsc::Receiver<EncodedWsFrame>, watch::Receiver<bool>), &'static str> {
        let (tx, rx) = mpsc::channel(HUB_CHANNEL_CAPACITY);
        let (conn_id, shutdown_rx) =
            self.try_insert_entry(user_id, session_token.into(), ConnSender::Encoded(tx))?;
        Ok((conn_id, rx, shutdown_rx))
    }

    fn try_insert_entry(
        &self,
        user_id: Uuid,
        session_token: String,
        tx: ConnSender,
    ) -> Result<(ConnId, watch::Receiver<bool>), &'static str> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());

        if inner.total_conns >= MAX_CONCURRENT_WS_GLOBAL {
            return Err("server websocket connection limit reached");
        }
        let user_conns_len = inner.connections.get(&user_id).map_or(0, HashMap::len);
        if user_conns_len >= MAX_CONCURRENT_WS_PER_USER {
            return Err("too many concurrent websocket connections for this user");
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let entry = ConnectionEntry {
            session_token,
            tx,
            shutdown: shutdown_tx,
        };

        inner
            .connections
            .entry(user_id)
            .or_default()
            .insert(conn_id, entry);
        inner.total_conns += 1;

        Ok((conn_id, shutdown_rx))
    }

    /// Registers a new connection for `user_id` associated with `session_token` and
    /// returns its unique connection ID, bounded outbound receiver, and shutdown signal.
    ///
    /// Panics if [`MAX_CONCURRENT_WS_PER_USER`] or [`MAX_CONCURRENT_WS_GLOBAL`] is exceeded;
    /// prefer [`Self::try_register_with_session`] in production request handlers.
    pub fn register_with_session(
        &self,
        user_id: Uuid,
        session_token: impl Into<String>,
    ) -> (ConnId, mpsc::Receiver<ServerWsMessage>, watch::Receiver<bool>) {
        self.try_register_with_session(user_id, session_token)
            .expect("websocket connection limit exceeded")
    }

    /// Removes a closed connection from the hub.
    pub fn unregister(&self, user_id: Uuid, conn_id: ConnId) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let removed = if let Some(user_conns) = inner.connections.get_mut(&user_id)
            && user_conns.remove(&conn_id).is_some()
        {
            if user_conns.is_empty() {
                inner.connections.remove(&user_id);
            }
            true
        } else {
            false
        };
        if removed {
            inner.total_conns = inner.total_conns.saturating_sub(1);
        }
    }

    /// Returns `true` if `user_id` has at least one active connection.
    pub fn is_online(&self, user_id: Uuid) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .connections
            .get(&user_id)
            .is_some_and(|c| !c.is_empty())
    }

    /// Number of distinct users currently connected.
    pub fn online_user_count(&self) -> usize {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.connections.len()
    }

    /// Signals every active WebSocket connection to shut down gracefully.
    pub fn shutdown_all(&self) -> usize {
        let all_entries: Vec<ConnectionEntry> = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.total_conns = 0;
            inner
                .connections
                .drain()
                .flat_map(|(_, conns)| conns.into_values())
                .collect()
        };
        let count = all_entries.len();
        for entry in all_entries {
            let _ = entry.shutdown.send(true);
        }
        count
    }

    /// Disconnects all active connections belonging to `user_id` and `session_token`.
    ///
    /// Returns the number of disconnected connections.
    pub fn disconnect_session(&self, user_id: Uuid, session_token: &str) -> usize {
        if session_token.is_empty() {
            return 0;
        }
        self.remove_matching_conns(user_id, |_, entry| entry.session_token == session_token)
    }

    /// Disconnects all active connections belonging to `user_id`.
    ///
    /// Returns the number of disconnected connections.
    pub fn disconnect_user(&self, user_id: Uuid) -> usize {
        let removed: Vec<ConnectionEntry> = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let entries: Vec<ConnectionEntry> = inner
                .connections
                .remove(&user_id)
                .map(|conns| conns.into_values().collect())
                .unwrap_or_default();
            inner.total_conns = inner.total_conns.saturating_sub(entries.len());
            entries
        };

        let count = removed.len();
        for entry in removed {
            let _ = entry.shutdown.send(true);
        }
        count
    }

    /// Disconnects all active connections for `user_id` except those matching
    /// `keep_session_token`.
    ///
    /// Returns the number of disconnected connections.
    pub fn disconnect_user_except_session(
        &self,
        user_id: Uuid,
        keep_session_token: &str,
    ) -> usize {
        self.remove_matching_conns(user_id, |_, entry| {
            entry.session_token != keep_session_token
        })
    }

    /// Sends a connection-scoped frame (such as `Pong`, `MessageAck`, or `Error`)
    /// exclusively to `(user_id, conn_id)`.
    ///
    /// Returns `true` if the frame was queued, or `false` if the connection is missing,
    /// closed, or evicted due to a full outbound buffer.
    pub fn send_to_conn(&self, user_id: Uuid, conn_id: ConnId, msg: ServerWsMessage) -> bool {
        let outcome = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner
                .connections
                .get(&user_id)
                .and_then(|conns| conns.get(&conn_id))
            else {
                return false;
            };
            match &entry.tx {
                ConnSender::Raw(tx) => match tx.try_send(msg) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => Err(true),
                    Err(TrySendError::Closed(_)) => Err(false),
                },
                ConnSender::Encoded(tx) => {
                    let Some(encoded) = EncodedWsFrame::encode(&msg) else {
                        return false;
                    };
                    match tx.try_send(encoded) {
                        Ok(()) => Ok(()),
                        Err(TrySendError::Full(_)) => Err(true),
                        Err(TrySendError::Closed(_)) => Err(false),
                    }
                }
            }
        };

        match outcome {
            Ok(()) => true,
            Err(was_full) => {
                if was_full {
                    tracing::warn!(
                        user_id = %user_id,
                        conn_id,
                        "evicting slow websocket consumer (outbound buffer full)"
                    );
                }
                self.evict_connections(user_id, &[conn_id]);
                false
            }
        }
    }

    /// Sends a message to all active connections for `user_id`.
    ///
    /// Returns the number of live connections that accepted the message.
    pub fn send_to_user(&self, user_id: Uuid, msg: ServerWsMessage) -> usize {
        self.send_to_user_except(user_id, None, msg)
    }

    /// Sends a message to all active connections for `user_id` except `exclude_conn_id`.
    ///
    /// Used to fan out a user's own sent messages to their other open devices/tabs
    /// without duplicating the `MessageAck` already delivered to the originating socket.
    pub fn send_to_user_except(
        &self,
        user_id: Uuid,
        exclude_conn_id: Option<ConnId>,
        msg: ServerWsMessage,
    ) -> usize {
        let mut encoded: Option<EncodedWsFrame> = None;
        let mut delivered = 0usize;
        let mut stale: Vec<(ConnId, bool)> = Vec::new();

        {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let Some(conns) = inner.connections.get(&user_id) else {
                return 0;
            };
            for (&conn_id, entry) in conns {
                if Some(conn_id) == exclude_conn_id {
                    continue;
                }
                let res = match &entry.tx {
                    ConnSender::Raw(tx) => match tx.try_send(msg.clone()) {
                        Ok(()) => Ok(()),
                        Err(TrySendError::Full(_)) => Err(true),
                        Err(TrySendError::Closed(_)) => Err(false),
                    },
                    ConnSender::Encoded(tx) => {
                        let frame = match encoded.as_ref() {
                            Some(f) => f.clone(),
                            None => match EncodedWsFrame::encode(&msg) {
                                Some(f) => {
                                    encoded = Some(f.clone());
                                    f
                                }
                                None => return 0,
                            },
                        };
                        match tx.try_send(frame) {
                            Ok(()) => Ok(()),
                            Err(TrySendError::Full(_)) => Err(true),
                            Err(TrySendError::Closed(_)) => Err(false),
                        }
                    }
                };
                match res {
                    Ok(()) => delivered += 1,
                    Err(was_full) => {
                        stale.push((conn_id, was_full));
                    }
                }
            }
        }

        if !stale.is_empty() {
            let mut evict_ids = Vec::with_capacity(stale.len());
            for (conn_id, was_full) in stale {
                if was_full {
                    tracing::warn!(
                        user_id = %user_id,
                        conn_id,
                        "evicting slow websocket consumer (outbound buffer full)"
                    );
                }
                evict_ids.push(conn_id);
            }
            self.evict_connections(user_id, &evict_ids);
        }

        delivered
    }

    /// Broadcasts a single [`Message`] frame to all `members` (excluding `sender_id`'s
    /// `origin_conn_id` so the originating socket receives only its `MessageAck`).
    ///
    /// Serializes the JSON payload **once** into a zero-copy `Utf8Bytes` buffer and acquires
    /// the hub read lock **once** for the entire fanout.
    pub fn broadcast_message(
        &self,
        members: &[Uuid],
        sender_id: Uuid,
        origin_conn_id: Option<ConnId>,
        message: &Message,
    ) {
        let mut msg_enum: Option<ServerWsMessage> = None;
        let mut encoded: Option<EncodedWsFrame> = None;
        let mut stale: Vec<(Uuid, ConnId, bool)> = Vec::new();

        {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            for &member_id in members {
                let Some(conns) = inner.connections.get(&member_id) else {
                    continue;
                };
                let exclude = if member_id == sender_id {
                    origin_conn_id
                } else {
                    None
                };
                for (&conn_id, entry) in conns {
                    if Some(conn_id) == exclude {
                        continue;
                    }
                    let res = match &entry.tx {
                        ConnSender::Raw(tx) => {
                            let m = msg_enum.get_or_insert_with(|| ServerWsMessage::Message {
                                message: message.clone(),
                            });
                            match tx.try_send(m.clone()) {
                                Ok(()) => Ok(()),
                                Err(TrySendError::Full(_)) => Err(true),
                                Err(TrySendError::Closed(_)) => Err(false),
                            }
                        }
                        ConnSender::Encoded(tx) => {
                            let frame = match encoded.as_ref() {
                                Some(f) => f.clone(),
                                None => {
                                    let m = msg_enum.get_or_insert_with(|| {
                                        ServerWsMessage::Message {
                                            message: message.clone(),
                                        }
                                    });
                                    match EncodedWsFrame::encode(m) {
                                        Some(f) => {
                                            encoded = Some(f.clone());
                                            f
                                        }
                                        None => return,
                                    }
                                }
                            };
                            match tx.try_send(frame) {
                                Ok(()) => Ok(()),
                                Err(TrySendError::Full(_)) => Err(true),
                                Err(TrySendError::Closed(_)) => Err(false),
                            }
                        }
                    };
                    if let Err(was_full) = res {
                        stale.push((member_id, conn_id, was_full));
                    }
                }
            }
        }

        for (user_id, conn_id, was_full) in stale {
            if was_full {
                tracing::warn!(
                    user_id = %user_id,
                    conn_id,
                    "evicting slow websocket consumer (outbound buffer full)"
                );
            }
            self.evict_connections(user_id, &[conn_id]);
        }
    }

    fn evict_connections(&self, user_id: Uuid, conn_ids: &[ConnId]) {
        self.remove_matching_conns(user_id, |id, _| conn_ids.contains(&id));
    }

    fn remove_matching_conns<F>(&self, user_id: Uuid, mut predicate: F) -> usize
    where
        F: FnMut(ConnId, &ConnectionEntry) -> bool,
    {
        let removed: Vec<ConnectionEntry> = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let Some(user_conns) = inner.connections.get_mut(&user_id) else {
                return 0;
            };
            let to_remove: Vec<ConnId> = user_conns
                .iter()
                .filter(|&(&id, entry)| predicate(id, entry))
                .map(|(&id, _)| id)
                .collect();
            let entries: Vec<ConnectionEntry> = to_remove
                .into_iter()
                .filter_map(|id| user_conns.remove(&id))
                .collect();
            let now_empty = user_conns.is_empty();
            if now_empty {
                inner.connections.remove(&user_id);
            }
            inner.total_conns = inner.total_conns.saturating_sub(entries.len());
            entries
        };

        let count = removed.len();
        for entry in removed {
            let _ = entry.shutdown.send(true);
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_register_enforces_per_user_and_global_caps() {
        let hub = ConnectionHub::new();
        let user_id = Uuid::new_v4();
        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_WS_PER_USER {
            let reg = hub
                .try_register_with_session(user_id, "sess-1")
                .expect("within per-user cap");
            guards.push(reg);
        }
        assert!(hub.try_register_with_session(user_id, "sess-1").is_err());

        // Another user can still register until global cap is hit.
        let other = Uuid::new_v4();
        assert!(hub.try_register_with_session(other, "sess-2").is_ok());
        hub.shutdown_all();

        // Fill up to MAX_CONCURRENT_WS_GLOBAL across distinct users.
        let mut remaining = MAX_CONCURRENT_WS_GLOBAL;
        let mut all_guards = Vec::with_capacity(MAX_CONCURRENT_WS_GLOBAL);
        while remaining > 0 {
            let uid = Uuid::new_v4();
            let batch = remaining.min(MAX_CONCURRENT_WS_PER_USER);
            for _ in 0..batch {
                all_guards.push(
                    hub.try_register_with_session(uid, "sess")
                        .expect("within global cap"),
                );
            }
            remaining -= batch;
        }
        assert!(hub.try_register_with_session(Uuid::new_v4(), "sess").is_err());
    }
}
