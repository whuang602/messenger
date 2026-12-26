mod chat;
mod repl;
mod watch;

use std::collections::HashMap;

use uuid::Uuid;

use crate::cli::client::ApiClient;
use crate::cli::session::SavedSession;
use crate::models::ServerWsMessage;

use super::username_map;

pub(super) use chat::run_interactive_chat;
pub(super) use watch::run_watch;

pub(super) async fn refresh_missing_user_for_frame(
    api: &ApiClient,
    saved: &SavedSession,
    frame: &ServerWsMessage,
    users_by_id: &mut HashMap<Uuid, String>,
) {
    let sender_id = match frame {
        ServerWsMessage::Message { message } | ServerWsMessage::MessageAck { message, .. } => {
            Some(message.sender_id)
        }
        _ => None,
    };
    if let Some(uid) = sender_id
        && !users_by_id.contains_key(&uid)
        && let Ok(users) = api.list_users(&saved.token).await
    {
        *users_by_id = username_map(&users, &saved.user);
    }
}
