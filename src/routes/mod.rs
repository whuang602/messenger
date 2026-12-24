pub mod ws;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::error::AppError;
use crate::hub::ConnectionHub;
use crate::models::{
    Conversation, ConversationKind, Message, ServerWsMessage, Session, User,
    direct_conversation_key, normalize_username, utc_now_micros,
};
use crate::storage::mirrored::MirroredStore;
use crate::storage::{AuditReport, NewMessage, ValidationStats};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 200;

#[derive(Debug, Clone)]
pub struct AppState {
    pub store: MirroredStore,
    pub hub: ConnectionHub,
}

impl AppState {
    pub fn new(store: MirroredStore) -> Self {
        Self {
            store,
            hub: ConnectionHub::new(),
        }
    }

    pub async fn authenticate_token(&self, token: &str) -> Result<User, AppError> {
        let session = self
            .store
            .get_session(token)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid or expired token".into()))?;

        let user = self
            .store
            .get_user_by_id(session.user_id)
            .await?
            .ok_or_else(|| AppError::Unauthorized("session user not found".into()))?;

        Ok(user)
    }

    /// Core 1-1 message pipeline shared by both HTTP `POST /api/v1/messages` and
    /// WebSocket `send_message` frames.
    pub async fn send_direct_message(
        &self,
        sender_id: Uuid,
        input: SendMessageInput,
    ) -> Result<Message, AppError> {
        if input.body.trim().is_empty() {
            return Err(AppError::BadRequest("message body cannot be empty".into()));
        }
        if input.body.len() > MAX_MESSAGE_BYTES {
            return Err(AppError::BadRequest(format!(
                "message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
            )));
        }

        let content_type = input
            .content_type
            .unwrap_or_else(|| "text/plain".to_string());
        if content_type.trim().is_empty() || content_type.len() > 64 {
            return Err(AppError::BadRequest("invalid content_type".into()));
        }

        let (conversation, recipient_id) = match (input.conversation_id, input.recipient_id) {
            (Some(conv_id), maybe_recipient) => {
                let conv = self
                    .store
                    .get_conversation(conv_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
                if !conv.has_member(sender_id) {
                    return Err(AppError::Forbidden(
                        "you are not a member of this conversation".into(),
                    ));
                }
                let recipient = conv.other_direct_member(sender_id).ok_or_else(|| {
                    AppError::BadRequest("only 1-1 direct conversations are supported yet".into())
                })?;
                if let Some(explicit) = maybe_recipient
                    && explicit != recipient
                {
                    return Err(AppError::BadRequest(
                        "recipient_id does not match the conversation peer".into(),
                    ));
                }
                (conv, recipient)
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
                (conv, recipient_id)
            }
            (None, None) => {
                return Err(AppError::BadRequest(
                    "either recipient_id or conversation_id is required".into(),
                ));
            }
        };

        let mut msg = self
            .store
            .create_message(&NewMessage {
                id: Uuid::new_v4(),
                conversation_id: conversation.id,
                sender_id,
                recipient_id: Some(recipient_id),
                content_type,
                body: input.body,
                created_at: utc_now_micros(),
            })
            .await?;

        // Attempt immediate real-time delivery over WebSocket if the recipient is online.
        let delivered_conns = self.hub.send_to_user(
            recipient_id,
            ServerWsMessage::Message {
                message: msg.clone(),
            },
        );

        if delivered_conns > 0 {
            let delivered_at = utc_now_micros();
            if let Some(updated) = self
                .store
                .mark_message_delivered(msg.id, delivered_at)
                .await?
            {
                msg = updated;
            }
            if let Some(ts) = msg.delivered_at {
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

        Ok(msg)
    }

    pub async fn get_or_create_direct_conversation(
        &self,
        user_a: Uuid,
        user_b: Uuid,
    ) -> Result<Conversation, AppError> {
        if user_a == user_b {
            return Err(AppError::BadRequest(
                "direct conversation requires two distinct users".into(),
            ));
        }

        let mut members = vec![user_a, user_b];
        members.sort();

        let proposed = Conversation {
            id: Uuid::new_v4(),
            kind: ConversationKind::Direct,
            direct_key: Some(direct_conversation_key(user_a, user_b)),
            members,
            last_seq: 0,
            created_at: utc_now_micros(),
        };

        let conv = self
            .store
            .get_or_create_direct_conversation(&proposed)
            .await?;
        Ok(conv)
    }
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/health", get(health))
        .route("/ws", get(ws::ws_handler))
        .route("/api/v1/users/register", post(register_user))
        .route("/api/v1/auth/login", post(login_user))
        .route("/api/v1/auth/logout", post(logout_user))
        .route("/api/v1/users/me", get(get_me))
        .route("/api/v1/users", get(list_users))
        .route("/api/v1/conversations", get(list_conversations))
        .route(
            "/api/v1/conversations/direct",
            post(create_direct_conversation),
        )
        .route(
            "/api/v1/conversations/{id}/messages",
            get(list_conversation_messages),
        )
        .route("/api/v1/messages", post(send_message_http))
        .route("/api/v1/storage/validation", get(get_storage_validation))
        .route("/api/v1/storage/audit", post(run_storage_audit))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ---- Auth Extractor ----

pub struct AuthContext {
    pub user: User,
    pub token: String,
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers)
            .ok_or_else(|| AppError::Unauthorized("missing Authorization: Bearer <token>".into()))?;
        let user = state.authenticate_token(&token).await?;
        Ok(AuthContext { user, token })
    }
}

// ---- Handlers ----

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    postgres: &'static str,
    custom_db_path: String,
    custom_db_file_bytes: Option<u64>,
    online_users: usize,
}

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, AppError> {
    let pg_ok = state.store.ping_postgres().await.is_ok();
    Ok(Json(HealthResponse {
        status: if pg_ok { "ok" } else { "degraded" },
        postgres: if pg_ok { "connected" } else { "unreachable" },
        custom_db_path: state.store.custom_db().path().display().to_string(),
        custom_db_file_bytes: state.store.custom_db().file_size_bytes(),
        online_users: state.hub.online_user_count(),
    }))
}

#[derive(Debug, Deserialize)]
struct AuthRequest {
    username: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthResponse {
    pub user: User,
    pub token: String,
}

async fn register_user(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), AppError> {
    let username = normalize_username(&req.username).map_err(AppError::BadRequest)?;
    let now = utc_now_micros();

    let user = User {
        id: Uuid::new_v4(),
        username,
        created_at: now,
    };
    state.store.create_user(&user).await?;

    let session = Session {
        token: Uuid::new_v4().to_string(),
        user_id: user.id,
        created_at: now,
    };
    state.store.create_session(&session).await?;

    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user,
            token: session.token,
        }),
    ))
}

async fn login_user(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, AppError> {
    let username = normalize_username(&req.username).map_err(AppError::BadRequest)?;

    let user = state
        .store
        .get_user_by_username(&username)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("user '{username}' not found")))?;

    let session = Session {
        token: Uuid::new_v4().to_string(),
        user_id: user.id,
        created_at: utc_now_micros(),
    };
    state.store.create_session(&session).await?;

    Ok(Json(AuthResponse {
        user,
        token: session.token,
    }))
}

async fn logout_user(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<StatusCode, AppError> {
    state.store.delete_session(&auth.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_me(auth: AuthContext) -> Json<User> {
    Json(auth.user)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UsersListResponse {
    pub users: Vec<User>,
}

async fn list_users(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Result<Json<UsersListResponse>, AppError> {
    let users = state.store.list_users().await?;
    Ok(Json(UsersListResponse { users }))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConversationsListResponse {
    pub conversations: Vec<Conversation>,
}

async fn list_conversations(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<ConversationsListResponse>, AppError> {
    let conversations = state.store.list_user_conversations(auth.user.id).await?;
    Ok(Json(ConversationsListResponse { conversations }))
}

#[derive(Debug, Deserialize)]
struct DirectConversationRequest {
    #[serde(default)]
    peer_user_id: Option<Uuid>,
    #[serde(default)]
    peer_username: Option<String>,
}

async fn create_direct_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<DirectConversationRequest>,
) -> Result<Json<Conversation>, AppError> {
    let peer = match (req.peer_user_id, req.peer_username) {
        (Some(id), _) => state
            .store
            .get_user_by_id(id)
            .await?
            .ok_or_else(|| AppError::NotFound("peer user not found".into()))?,
        (None, Some(raw_name)) => {
            let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
            state
                .store
                .get_user_by_username(&name)
                .await?
                .ok_or_else(|| AppError::NotFound(format!("peer user '{name}' not found")))?
        }
        (None, None) => {
            return Err(AppError::BadRequest(
                "either peer_user_id or peer_username is required".into(),
            ));
        }
    };

    let conv = state
        .get_or_create_direct_conversation(auth.user.id, peer.id)
        .await?;
    Ok(Json(conv))
}

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    #[serde(default)]
    after_seq: i64,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MessagesListResponse {
    pub messages: Vec<Message>,
}

async fn list_conversation_messages(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<MessagesListResponse>, AppError> {
    let conv = state
        .store
        .get_conversation(conversation_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    if !conv.has_member(auth.user.id) {
        return Err(AppError::Forbidden(
            "you are not a member of this conversation".into(),
        ));
    }

    let limit = query
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .clamp(1, MAX_HISTORY_LIMIT);

    let messages = state
        .store
        .list_messages(conversation_id, query.after_seq, limit)
        .await?;
    Ok(Json(MessagesListResponse { messages }))
}

#[derive(Debug, Deserialize)]
pub struct SendMessageInput {
    #[serde(default)]
    pub recipient_id: Option<Uuid>,
    #[serde(default)]
    pub conversation_id: Option<Uuid>,
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

async fn send_message_http(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(input): Json<SendMessageInput>,
) -> Result<(StatusCode, Json<Message>), AppError> {
    let message = state.send_direct_message(auth.user.id, input).await?;
    Ok((StatusCode::CREATED, Json(message)))
}

async fn get_storage_validation(State(state): State<AppState>) -> Json<ValidationStats> {
    Json(state.store.validation_stats())
}

async fn run_storage_audit(State(state): State<AppState>) -> Result<Json<AuditReport>, AppError> {
    let report = state.store.run_full_audit().await?;
    Ok(Json(report))
}
