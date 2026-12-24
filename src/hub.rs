use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tokio::sync::mpsc;
use uuid::Uuid;

use crate::models::ServerWsMessage;

pub type ConnId = u64;
type UserConnections = HashMap<ConnId, mpsc::UnboundedSender<ServerWsMessage>>;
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

    /// Registers a new connection for `user_id` and returns its unique connection ID
    /// along with the outbound receiver channel.
    pub fn register(&self, user_id: Uuid) -> (ConnId, mpsc::UnboundedReceiver<ServerWsMessage>) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();

        let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
        map.entry(user_id).or_default().insert(conn_id, tx);

        (conn_id, rx)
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

    /// Sends a message to all active connections for `user_id`.
    ///
    /// Returns the number of live connections that accepted the message.
    pub fn send_to_user(&self, user_id: Uuid, msg: ServerWsMessage) -> usize {
        let senders: Vec<(ConnId, mpsc::UnboundedSender<ServerWsMessage>)> = {
            let map = self.connections.read().unwrap_or_else(|e| e.into_inner());
            match map.get(&user_id) {
                Some(conns) => conns.iter().map(|(&id, tx)| (id, tx.clone())).collect(),
                None => return 0,
            }
        };

        let mut delivered = 0;
        let mut stale = Vec::new();

        for (conn_id, tx) in senders {
            if tx.send(msg.clone()).is_ok() {
                delivered += 1;
            } else {
                stale.push(conn_id);
            }
        }

        if !stale.is_empty() {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            if let Some(user_conns) = map.get_mut(&user_id) {
                for conn_id in stale {
                    user_conns.remove(&conn_id);
                }
                if user_conns.is_empty() {
                    map.remove(&user_id);
                }
            }
        }

        delivered
    }
}
