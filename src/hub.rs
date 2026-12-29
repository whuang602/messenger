use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::models::ServerWsMessage;

pub type ConnId = u64;
pub const HUB_CHANNEL_CAPACITY: usize = 256;
/// Maximum concurrent WebSocket connections allowed per authenticated user.
pub const MAX_CONCURRENT_WS_PER_USER: usize = 32;
/// Maximum total concurrent WebSocket connections allowed across the server.
pub const MAX_CONCURRENT_WS_GLOBAL: usize = 2048;

struct ConnectionEntry {
    session_token: String,
    tx: mpsc::Sender<ServerWsMessage>,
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
type ConnectionMap = HashMap<Uuid, UserConnections>;

/// Tracks active WebSocket connections per user so the server can deliver messages
/// in real time across one or more connected sessions/tabs.
#[derive(Debug, Default, Clone)]
pub struct ConnectionHub {
    next_conn_id: Arc<AtomicU64>,
    connections: Arc<RwLock<ConnectionMap>>,
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new connection without session-token association.
    ///
    /// Prefer [`Self::try_register_with_session`] for authenticated WebSocket connections
    /// so connection caps and session revocation are enforced.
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
        let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());

        let total_conns: usize = map.values().map(HashMap::len).sum();
        if total_conns >= MAX_CONCURRENT_WS_GLOBAL {
            return Err("server websocket connection limit reached");
        }
        let user_conns_len = map.get(&user_id).map_or(0, HashMap::len);
        if user_conns_len >= MAX_CONCURRENT_WS_PER_USER {
            return Err("too many concurrent websocket connections for this user");
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel(HUB_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let entry = ConnectionEntry {
            session_token: session_token.into(),
            tx,
            shutdown: shutdown_tx,
        };

        map.entry(user_id).or_default().insert(conn_id, entry);

        Ok((conn_id, rx, shutdown_rx))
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
        let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
        if let Some(user_conns) = map.get_mut(&user_id) {
            user_conns.remove(&conn_id);
            if user_conns.is_empty() {
                map.remove(&user_id);
            }
        }
    }

    /// Returns `true` if `user_id` has at least one active connection.
    pub fn is_online(&self, user_id: Uuid) -> bool {
        let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
        map.get(&user_id).is_some_and(|c| !c.is_empty())
    }

    /// Number of distinct users currently connected.
    pub fn online_user_count(&self) -> usize {
        let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
        map.len()
    }

    /// Signals every active WebSocket connection to shut down gracefully.
    pub fn shutdown_all(&self) -> usize {
        let all_entries: Vec<ConnectionEntry> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            map.drain()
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

        let removed: Vec<ConnectionEntry> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let Some(user_conns) = map.get_mut(&user_id) else {
                return 0;
            };
            let to_remove: Vec<ConnId> = user_conns
                .iter()
                .filter(|(_, entry)| entry.session_token == session_token)
                .map(|(&id, _)| id)
                .collect();
            let entries: Vec<ConnectionEntry> = to_remove
                .into_iter()
                .filter_map(|id| user_conns.remove(&id))
                .collect();
            if user_conns.is_empty() {
                map.remove(&user_id);
            }
            entries
        };

        let count = removed.len();
        for entry in removed {
            let _ = entry.shutdown.send(true);
        }
        count
    }

    /// Disconnects all active connections belonging to `user_id`.
    ///
    /// Returns the number of disconnected connections.
    pub fn disconnect_user(&self, user_id: Uuid) -> usize {
        let removed: Vec<ConnectionEntry> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            map.remove(&user_id)
                .map(|conns| conns.into_values().collect())
                .unwrap_or_default()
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
        let removed: Vec<ConnectionEntry> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let Some(user_conns) = map.get_mut(&user_id) else {
                return 0;
            };
            let to_remove: Vec<ConnId> = user_conns
                .iter()
                .filter(|(_, entry)| entry.session_token != keep_session_token)
                .map(|(&id, _)| id)
                .collect();
            let entries: Vec<ConnectionEntry> = to_remove
                .into_iter()
                .filter_map(|id| user_conns.remove(&id))
                .collect();
            if user_conns.is_empty() {
                map.remove(&user_id);
            }
            entries
        };

        let count = removed.len();
        for entry in removed {
            let _ = entry.shutdown.send(true);
        }
        count
    }

    /// Sends a connection-scoped frame (such as `Pong`, `MessageAck`, or `Error`)
    /// exclusively to `(user_id, conn_id)`.
    ///
    /// Returns `true` if the frame was queued, or `false` if the connection is missing,
    /// closed, or evicted due to a full outbound buffer.
    pub fn send_to_conn(&self, user_id: Uuid, conn_id: ConnId, msg: ServerWsMessage) -> bool {
        let tx = {
            let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
            map.get(&user_id)
                .and_then(|conns| conns.get(&conn_id))
                .map(|entry| entry.tx.clone())
        };

        let Some(tx) = tx else {
            return false;
        };

        match tx.try_send(msg) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                tracing::warn!(
                    user_id = %user_id,
                    conn_id,
                    "evicting slow websocket consumer (outbound buffer full)"
                );
                self.evict_connections(user_id, &[conn_id]);
                false
            }
            Err(TrySendError::Closed(_)) => {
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
        let senders: Vec<(ConnId, mpsc::Sender<ServerWsMessage>)> = {
            let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
            match map.get(&user_id) {
                Some(conns) => conns
                    .iter()
                    .filter(|&(&id, _)| Some(id) != exclude_conn_id)
                    .map(|(&id, entry)| (id, entry.tx.clone()))
                    .collect(),
                None => return 0,
            }
        };

        let mut delivered = 0;
        let mut stale = Vec::new();

        for (conn_id, tx) in senders {
            match tx.try_send(msg.clone()) {
                Ok(()) => delivered += 1,
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(
                        user_id = %user_id,
                        conn_id,
                        "evicting slow websocket consumer (outbound buffer full)"
                    );
                    stale.push(conn_id);
                }
                Err(TrySendError::Closed(_)) => {
                    stale.push(conn_id);
                }
            }
        }

        if !stale.is_empty() {
            self.evict_connections(user_id, &stale);
        }

        delivered
    }

    fn evict_connections(&self, user_id: Uuid, conn_ids: &[ConnId]) {
        let removed: Vec<ConnectionEntry> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let Some(user_conns) = map.get_mut(&user_id) else {
                return;
            };
            let entries: Vec<ConnectionEntry> = conn_ids
                .iter()
                .filter_map(|id| user_conns.remove(id))
                .collect();
            if user_conns.is_empty() {
                map.remove(&user_id);
            }
            entries
        };

        for entry in removed {
            let _ = entry.shutdown.send(true);
        }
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
