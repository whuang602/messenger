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
use crate::storage::ValidatedMessageInput;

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

fn validate_content_type(ct: &str) -> Result<String, AppError> {
    let trimmed = ct.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CONTENT_TYPE_LEN
        || !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return Err(AppError::BadRequest("invalid content_type".into()));
    }
    Ok(trimmed.to_string())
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
        // Reserve one rate-limit slot up front in a single lock acquisition;
        // cheap pre-DB 400 validation errors refund on drop, whereas 403/404
        // authorization or missing-target probes consume the slot so non-members
        // cannot flood unlimited lock-contention attempts.
        let rate_slot = self.reserve_message_rate_limit_slot(sender_id)?;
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

        let explicit_content_type = if is_e2ee {
            Some(E2EE_MESSAGE_CONTENT_TYPE.to_string())
        } else {
            input
                .content_type
                .as_deref()
                .map(validate_content_type)
                .transpose()?
        };

        let create_res: Result<(ConversationKind, Message, Vec<Uuid>), AppError> =
            match (input.conversation_id, input.recipient_id) {
                (Some(conv_id), maybe_recipient) => {
                    // Validate conversation existence, membership, direct/group peer rules,
                    // and attachment ownership inside PostgreSQL without pre-flight reads.
                    self.store
                        .create_message(ValidatedMessageInput {
                            id: Uuid::new_v4(),
                            conversation_id: conv_id,
                            sender_id,
                            explicit_recipient_id: maybe_recipient,
                            explicit_content_type,
                            body: input.body,
                            attachment_id: input.attachment_id,
                            created_at: utc_now_micros(),
                        })
                        .await
                        .map_err(AppError::from)
                }
                (None, Some(recipient_id)) => {
                    if recipient_id == sender_id {
                        return Err(AppError::BadRequest(
                            "cannot send a direct message to yourself".into(),
                        ));
                    }
                    if self.store.get_user_by_id(recipient_id).await?.is_none() {
                        rate_slot.commit();
                        return Err(AppError::NotFound("recipient user not found".into()));
                    }
                    let conversation = self
                        .get_or_create_direct_conversation(sender_id, recipient_id)
                        .await?;
                    self.store
                        .create_message(ValidatedMessageInput {
                            id: Uuid::new_v4(),
                            conversation_id: conversation.id,
                            sender_id,
                            explicit_recipient_id: Some(recipient_id),
                            explicit_content_type,
                            body: input.body,
                            attachment_id: input.attachment_id,
                            created_at: utc_now_micros(),
                        })
                        .await
                        .map_err(AppError::from)
                }
                (None, None) => {
                    return Err(AppError::BadRequest(
                        "either recipient_id or conversation_id is required".into(),
                    ));
                }
            };

        let (conv_kind, mut msg, committed_members) = match create_res {
            Ok(ok) => {
                rate_slot.commit();
                ok
            }
            Err(err) => {
                if matches!(err, AppError::Forbidden(_) | AppError::NotFound(_)) {
                    rate_slot.commit();
                }
                return Err(err);
            }
        };

        match conv_kind {
            ConversationKind::Direct => {
                if let Some(recipient_id) = msg.recipient_id {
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
                                msg.delivered_at = update.delivered_at;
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
                // Fan out the sender's own message to their other connected sessions/surfaces
                // (e.g., CLI -> Web or Mobile -> Desktop) so every surface stays live in sync.
                self.hub.send_to_user_except(
                    sender_id,
                    origin_conn_id,
                    ServerWsMessage::Message {
                        message: msg.clone(),
                    },
                );
            }
            ConversationKind::Group => {
                // Serialize once and fan out under a single hub read lock to the exact
                // post-lock committed member list (including sender's other tabs while
                // skipping `origin_conn_id`), so concurrently removed members never receive
                // post-removal pushes.
                self.hub
                    .broadcast_message(&committed_members, sender_id, origin_conn_id, &msg);
            }
        }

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

    let limit = query
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .min(MAX_HISTORY_LIMIT);

    // Both `list_messages*_for_user` queries inner-join `conversation_members`, so a
    // non-empty result already proves membership. Only verify 404 vs 403 when empty.
    let (mut messages, has_more) = if let Some(before_seq) = query.before_seq {
        let mut fetched = state
            .store
            .list_messages_before_for_user(conversation_id, auth.user.id, before_seq, limit + 1)
            .await?;
        if fetched.is_empty() {
            state
                .require_conversation_member(conversation_id, auth.user.id)
                .await?;
        }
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
        if fetched.is_empty() {
            state
                .require_conversation_member(conversation_id, auth.user.id)
                .await?;
        }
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
