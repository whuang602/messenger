use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;
use crate::hub::ConnId;
use crate::models::{
    ConversationKind, E2EE_MESSAGE_CONTENT_TYPE, MAX_E2EE_MESSAGE_BYTES, Message, ServerWsMessage,
    has_visible_message_content, utc_now_micros,
};
use crate::storage::NewMessage;

use super::state::{AppState, AuthContext};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_CONTENT_TYPE_LEN: usize = 64;
const MAX_CLIENT_MSG_ID_LEN: usize = 128;
const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 200;

fn validate_client_msg_id(client_msg_id: Option<&str>) -> Result<(), AppError> {
    if let Some(id) = client_msg_id {
        if id.len() > MAX_CLIENT_MSG_ID_LEN {
            return Err(AppError::BadRequest(format!(
                "client_msg_id exceeds maximum length of {MAX_CLIENT_MSG_ID_LEN} bytes"
            )));
        }
        if id.chars().any(char::is_control) {
            return Err(AppError::BadRequest(
                "client_msg_id must not contain control characters".into(),
            ));
        }
    }
    Ok(())
}

impl AppState {
    /// Core 1-1 and group message pipeline shared by HTTP `POST /api/v1/messages` and
    /// WebSocket `send_message` frames.
    pub async fn send_direct_message(
        &self,
        sender_id: Uuid,
        input: SendMessageInput,
    ) -> Result<Message, AppError> {
        self.send_direct_message_from_conn(sender_id, None, input)
            .await
    }

    /// Sends a 1-1 or group message and fans it out to all other conversation members' live
    /// connections as well as the sender's other connected surfaces (excluding `origin_conn_id`,
    /// which receives the `MessageAck` directly).
    pub async fn send_direct_message_from_conn(
        &self,
        sender_id: Uuid,
        origin_conn_id: Option<ConnId>,
        input: SendMessageInput,
    ) -> Result<Message, AppError> {
        self.check_message_rate_limit(sender_id)?;
        validate_client_msg_id(input.client_msg_id.as_deref())?;

        if input.body.contains('\0') {
            return Err(AppError::BadRequest(
                "message body must not contain NUL bytes".into(),
            ));
        }
        if input.attachment_id.is_none() && !has_visible_message_content(&input.body) {
            return Err(AppError::BadRequest("message body cannot be empty".into()));
        }
        if !input.body.is_empty() && !has_visible_message_content(&input.body) {
            return Err(AppError::BadRequest(
                "message caption cannot be whitespace or invisible characters only".into(),
            ));
        }
        let is_e2ee = input
            .content_type
            .as_deref()
            .is_some_and(crate::models::is_e2ee_message_content_type);
        if is_e2ee && !input.body.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(AppError::BadRequest(
                "E2EE message body must contain printable ASCII characters only".into(),
            ));
        }
        let max_body_bytes = if is_e2ee {
            MAX_E2EE_MESSAGE_BYTES
        } else {
            MAX_MESSAGE_BYTES
        };
        if input.body.len() > max_body_bytes {
            return Err(AppError::BadRequest(format!(
                "message body exceeds maximum size of {max_body_bytes} bytes"
            )));
        }

        let (conversation, recipient_id) = match (input.conversation_id, input.recipient_id) {
            (Some(conv_id), maybe_recipient) => {
                let conv = self.require_conversation_member(conv_id, sender_id).await?;
                match conv.kind {
                    ConversationKind::Direct => {
                        let recipient = conv.other_direct_member(sender_id).ok_or_else(|| {
                            AppError::BadRequest("invalid direct conversation".into())
                        })?;
                        if let Some(explicit) = maybe_recipient
                            && explicit != recipient
                        {
                            return Err(AppError::BadRequest(
                                "recipient_id does not match the conversation peer".into(),
                            ));
                        }
                        (conv, Some(recipient))
                    }
                    ConversationKind::Group => {
                        if maybe_recipient.is_some() {
                            return Err(AppError::BadRequest(
                                "recipient_id cannot be set on group messages".into(),
                            ));
                        }
                        (conv, None)
                    }
                }
            }
            (None, Some(recipient_id)) => {
                if recipient_id == sender_id {
                    return Err(AppError::BadRequest(
                        "cannot send a direct message to yourself".into(),
                    ));
                }
                if self.store.get_user_by_id(recipient_id).await?.is_none() {
                    return Err(AppError::NotFound("recipient user not found".into()));
                }
                let conv = self
                    .get_or_create_direct_conversation(sender_id, recipient_id)
                    .await?;
                (conv, Some(recipient_id))
            }
            (None, None) => {
                return Err(AppError::BadRequest(
                    "either recipient_id or conversation_id is required".into(),
                ));
            }
        };

        if conversation.current_e2ee_epoch > 0 && !is_e2ee {
            return Err(AppError::E2eeRequired(
                "this conversation has end-to-end encryption enabled; plaintext messages are not permitted".into(),
            ));
        }
        if conversation.current_e2ee_epoch == 0 && is_e2ee {
            return Err(AppError::BadRequest(
                "cannot send an encrypted message before an E2EE epoch has been created for this conversation".into(),
            ));
        }

        let attachment_meta = if let Some(att_id) = input.attachment_id {
            let meta = self
                .store
                .get_attachment_meta(att_id)
                .await?
                .ok_or_else(|| AppError::NotFound("attachment not found".into()))?;
            if meta.conversation_id != conversation.id || meta.uploader_id != sender_id {
                return Err(AppError::Forbidden(
                    "you do not have permission to attach this image to this conversation".into(),
                ));
            }
            if conversation.current_e2ee_epoch > 0 && meta.content_type != "application/octet-stream"
            {
                return Err(AppError::E2eeRequired(
                    "this conversation has end-to-end encryption enabled; plaintext image attachments are not permitted".into(),
                ));
            }
            Some(meta)
        } else {
            None
        };

        let default_ct = attachment_meta
            .as_ref()
            .map(|a| a.content_type.as_str())
            .unwrap_or("text/plain");
        let content_type = if is_e2ee {
            E2EE_MESSAGE_CONTENT_TYPE.to_string()
        } else {
            input
                .content_type
                .as_deref()
                .unwrap_or(default_ct)
                .trim()
                .to_string()
        };
        if content_type.is_empty()
            || content_type.len() > MAX_CONTENT_TYPE_LEN
            || !content_type
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b))
        {
            return Err(AppError::BadRequest("invalid content_type".into()));
        }

        self.acquire_message_rate_limit_slot(sender_id)?;

        let (mut msg, committed_members) = self
            .store
            .create_message(&NewMessage {
                id: Uuid::new_v4(),
                conversation_id: conversation.id,
                sender_id,
                recipient_id,
                content_type,
                body: input.body,
                attachment_id: input.attachment_id,
                created_at: utc_now_micros(),
            })
            .await?;

        match conversation.kind {
            ConversationKind::Direct => {
                if let Some(recipient_id) = recipient_id {
                    // Attempt immediate real-time delivery over WebSocket if the recipient is online.
                    // Only recipient connections count toward `delivered_at`.
                    let delivered_conns = self.hub.send_to_user(
                        recipient_id,
                        ServerWsMessage::Message {
                            message: msg.clone(),
                        },
                    );

                    if delivered_conns > 0 {
                        let delivered_at = utc_now_micros();
                        match self
                            .store
                            .mark_message_delivered(msg.id, delivered_at)
                            .await
                        {
                            Ok(Some(update)) => {
                                msg = update.message;
                                if update.newly_delivered
                                    && let Some(ts) = msg.delivered_at
                                {
                                    self.hub.send_to_user(
                                        sender_id,
                                        ServerWsMessage::Delivered {
                                            message_id: msg.id,
                                            conversation_id: msg.conversation_id,
                                            delivered_at: ts,
                                        },
                                    );
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::error!(
                                    message_id = %msg.id,
                                    error = %err,
                                    "failed to persist delivered_at after live push"
                                );
                            }
                        }
                    }
                }
            }
            ConversationKind::Group => {
                // Fan out using the exact post-lock committed member list so a
                // concurrently removed member never receives post-removal pushes.
                for &member_id in &committed_members {
                    if member_id != sender_id {
                        self.hub.send_to_user(
                            member_id,
                            ServerWsMessage::Message {
                                message: msg.clone(),
                            },
                        );
                    }
                }
            }
        }

        // Fan out the sender's own message to their other connected sessions/surfaces
        // (e.g., CLI -> Web or Mobile -> Desktop) so every surface stays live in sync.
        self.hub.send_to_user_except(
            sender_id,
            origin_conn_id,
            ServerWsMessage::Message {
                message: msg.clone(),
            },
        );

        Ok(msg)
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct MessagesQuery {
    #[serde(default)]
    after_seq: Option<i64>,
    #[serde(default)]
    before_seq: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MessagesListResponse {
    pub messages: Vec<Message>,
    #[serde(default)]
    pub has_more: bool,
}

pub(super) async fn list_conversation_messages(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<MessagesListResponse>, AppError> {
    if query.after_seq.is_some() && query.before_seq.is_some() {
        return Err(AppError::BadRequest(
            "cannot specify both after_seq and before_seq".into(),
        ));
    }
    if let Some(after) = query.after_seq
        && after < 0
    {
        return Err(AppError::BadRequest(
            "after_seq must be non-negative".into(),
        ));
    }
    if let Some(before) = query.before_seq
        && before < 0
    {
        return Err(AppError::BadRequest(
            "before_seq must be non-negative".into(),
        ));
    }
    if query.limit == Some(0) {
        return Err(AppError::BadRequest("limit must be at least 1".into()));
    }

    state
        .require_conversation_member(conversation_id, auth.user.id)
        .await?;

    let limit = query
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .min(MAX_HISTORY_LIMIT);

    let (mut messages, has_more) = if let Some(before_seq) = query.before_seq {
        let mut fetched = state
            .store
            .list_messages_before_for_user(conversation_id, auth.user.id, before_seq, limit + 1)
            .await?;
        let more = fetched.len() > limit;
        if more {
            let excess = fetched.len() - limit;
            fetched.drain(0..excess);
        }
        (fetched, more)
    } else {
        let after_seq = query.after_seq.unwrap_or(0);
        let mut fetched = state
            .store
            .list_messages_for_user(conversation_id, auth.user.id, after_seq, limit + 1)
            .await?;
        let more = fetched.len() > limit;
        if more {
            fetched.truncate(limit);
        }
        (fetched, more)
    };

    // Ensure consistent ascending sequence order in the response.
    messages.sort_by_key(|m| m.seq);

    Ok(Json(MessagesListResponse { messages, has_more }))
}

#[derive(Debug, Deserialize)]
pub struct SendMessageInput {
    #[serde(default)]
    pub recipient_id: Option<Uuid>,
    #[serde(default)]
    pub conversation_id: Option<Uuid>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub client_msg_id: Option<String>,
    #[serde(default)]
    pub attachment_id: Option<Uuid>,
}

pub(super) async fn send_message_http(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(input): Json<SendMessageInput>,
) -> Result<(StatusCode, Json<Message>), AppError> {
    let message = state.send_direct_message(auth.user.id, input).await?;
    Ok((StatusCode::CREATED, Json(message)))
}
