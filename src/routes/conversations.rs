use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{
    Conversation, ConversationKind, ConversationSummary, MAX_GROUP_MEMBERS, ReadCursor,
    ServerWsMessage, direct_conversation_key, normalize_group_name, normalize_username,
    utc_now_micros,
};

use super::state::{AppState, AuthContext};

impl AppState {
    /// Monotonically advances `user_id`'s read cursor in `conversation_id` (clamped to
    /// `conversation.last_seq`) and broadcasts `ReadUpdated` exclusively to `user_id`'s
    /// connected sessions so unread badges clear in lockstep without leaking read state
    /// to peers.
    pub async fn mark_conversation_read(
        &self,
        user_id: Uuid,
        conversation_id: Uuid,
        seq: i64,
    ) -> Result<ReadCursor, AppError> {
        if seq < 0 {
            return Err(AppError::BadRequest("seq must be non-negative".into()));
        }

        let conv = self
            .store
            .get_conversation(conversation_id)
            .await?
            .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;
        if !conv.has_member(user_id) {
            return Err(AppError::Forbidden(
                "you are not a member of this conversation".into(),
            ));
        }

        let update = self
            .store
            .mark_conversation_read(conversation_id, user_id, seq)
            .await?
            .ok_or_else(|| {
                AppError::Forbidden("you are not a member of this conversation".into())
            })?;

        if update.advanced {
            self.hub.send_to_user(
                user_id,
                ServerWsMessage::ReadUpdated {
                    conversation_id,
                    user_id,
                    last_read_seq: update.cursor.last_read_seq,
                },
            );
        }

        Ok(update.cursor)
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
            name: None,
            creator_id: None,
            share_history_with_new_members: false,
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

#[derive(Debug, Serialize, Deserialize)]
pub struct ConversationsListResponse {
    pub conversations: Vec<ConversationSummary>,
}

pub(super) async fn list_conversations(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<ConversationsListResponse>, AppError> {
    let conversations = state
        .store
        .list_user_conversation_summaries(auth.user.id)
        .await?;
    Ok(Json(ConversationsListResponse { conversations }))
}

#[derive(Debug, Deserialize)]
pub(super) struct DirectConversationRequest {
    #[serde(default)]
    peer_user_id: Option<Uuid>,
    #[serde(default)]
    peer_username: Option<String>,
}

pub(super) async fn create_direct_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<DirectConversationRequest>,
) -> Result<Json<Conversation>, AppError> {
    let peer = match (req.peer_user_id, req.peer_username) {
        (Some(id), maybe_raw_name) => {
            let user = state
                .store
                .get_user_by_id(id)
                .await?
                .ok_or_else(|| AppError::NotFound("peer user not found".into()))?;
            if let Some(raw_name) = maybe_raw_name {
                let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                if user.username != name {
                    return Err(AppError::BadRequest(
                        "peer_user_id and peer_username refer to different users".into(),
                    ));
                }
            }
            user
        }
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
pub(super) struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    member_ids: Vec<Uuid>,
    #[serde(default)]
    member_usernames: Vec<String>,
    #[serde(default)]
    share_history_with_new_members: bool,
}

pub(super) async fn create_group_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Conversation>), AppError> {
    if req
        .member_ids
        .len()
        .saturating_add(req.member_usernames.len())
        > MAX_GROUP_MEMBERS * 2
    {
        return Err(AppError::BadRequest(format!(
            "too many member entries (maximum {})",
            MAX_GROUP_MEMBERS * 2
        )));
    }

    state.check_group_create_rate_limit(auth.user.id)?;

    let name = normalize_group_name(&req.name).map_err(AppError::BadRequest)?;

    let unique_ids: BTreeSet<Uuid> = req.member_ids.into_iter().collect();
    let mut unique_usernames = BTreeSet::new();
    for raw_name in req.member_usernames {
        let normalized = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
        unique_usernames.insert(normalized);
    }

    let non_self_ids = unique_ids.iter().filter(|&&id| id != auth.user.id).count();
    let non_self_usernames = unique_usernames
        .iter()
        .filter(|u| u.as_str() != auth.user.username.as_str())
        .count();
    if non_self_ids >= MAX_GROUP_MEMBERS || non_self_usernames >= MAX_GROUP_MEMBERS {
        return Err(AppError::BadRequest(format!(
            "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
        )));
    }

    let mut resolved_members = BTreeSet::new();
    resolved_members.insert(auth.user.id);

    for uid in unique_ids {
        if uid == auth.user.id {
            continue;
        }
        if resolved_members.len() >= MAX_GROUP_MEMBERS {
            return Err(AppError::BadRequest(format!(
                "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
            )));
        }
        state
            .store
            .get_user_by_id(uid)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("member user '{uid}' not found")))?;
        resolved_members.insert(uid);
    }

    for uname in unique_usernames {
        if uname == auth.user.username {
            continue;
        }
        let user = state
            .store
            .get_user_by_username(&uname)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("member user '{uname}' not found")))?;
        resolved_members.insert(user.id);
        if resolved_members.len() > MAX_GROUP_MEMBERS {
            return Err(AppError::BadRequest(format!(
                "group conversation cannot exceed {MAX_GROUP_MEMBERS} members"
            )));
        }
    }

    let members: Vec<Uuid> = resolved_members.into_iter().collect();
    if members.len() < 2 {
        return Err(AppError::BadRequest(
            "group conversation requires at least 2 members".into(),
        ));
    }

    state.acquire_group_create_rate_limit_slot(auth.user.id)?;

    let proposed = Conversation {
        id: Uuid::new_v4(),
        kind: ConversationKind::Group,
        direct_key: None,
        name: Some(name),
        creator_id: Some(auth.user.id),
        share_history_with_new_members: req.share_history_with_new_members,
        members,
        last_seq: 0,
        created_at: utc_now_micros(),
    };

    let conv = state.store.create_group_conversation(&proposed).await?;

    for &member_id in &conv.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: conv.clone(),
            },
        );
    }

    Ok((StatusCode::CREATED, Json(conv)))
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateConversationRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    share_history_with_new_members: Option<bool>,
}

pub(super) async fn update_conversation(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<UpdateConversationRequest>,
) -> Result<Json<Conversation>, AppError> {
    if req.name.is_none() && req.share_history_with_new_members.is_none() {
        return Err(AppError::BadRequest(
            "at least one of name or share_history_with_new_members must be provided".into(),
        ));
    }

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
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "only group conversations can be updated".into(),
        ));
    }
    if conv.creator_id != Some(auth.user.id) {
        return Err(AppError::Forbidden(
            "only the group owner can update this conversation".into(),
        ));
    }

    let new_name = req
        .name
        .as_deref()
        .map(normalize_group_name)
        .transpose()
        .map_err(AppError::BadRequest)?;

    let updated = state
        .store
        .update_conversation(
            conversation_id,
            auth.user.id,
            new_name.as_deref(),
            req.share_history_with_new_members,
        )
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }

    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
pub(super) struct AddMemberRequest {
    #[serde(default)]
    user_id: Option<Uuid>,
    #[serde(default)]
    username: Option<String>,
}

pub(super) async fn add_conversation_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<Conversation>, AppError> {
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
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "cannot add members to a direct conversation".into(),
        ));
    }
    if conv.creator_id != Some(auth.user.id) {
        return Err(AppError::Forbidden(
            "only the group owner can add members".into(),
        ));
    }

    let target = match (req.user_id, req.username) {
        (Some(id), maybe_raw_name) => {
            let user = state
                .store
                .get_user_by_id(id)
                .await?
                .ok_or_else(|| AppError::NotFound("user not found".into()))?;
            if let Some(raw_name) = maybe_raw_name {
                let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
                if user.username != name {
                    return Err(AppError::BadRequest(
                        "user_id and username refer to different users".into(),
                    ));
                }
            }
            user
        }
        (None, Some(raw_name)) => {
            let name = normalize_username(&raw_name).map_err(AppError::BadRequest)?;
            state
                .store
                .get_user_by_username(&name)
                .await?
                .ok_or_else(|| AppError::NotFound(format!("user '{name}' not found")))?
        }
        (None, None) => {
            return Err(AppError::BadRequest(
                "either user_id or username is required".into(),
            ));
        }
    };

    let updated = state
        .store
        .add_conversation_member(conversation_id, auth.user.id, target.id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }

    Ok(Json(updated))
}

pub(super) async fn remove_conversation_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((conversation_id, target_user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Conversation>, AppError> {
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
    if conv.kind != ConversationKind::Group {
        return Err(AppError::BadRequest(
            "cannot remove members from a direct conversation".into(),
        ));
    }

    let is_owner = conv.creator_id == Some(auth.user.id);
    let is_self = target_user_id == auth.user.id;
    if !is_owner && !is_self {
        return Err(AppError::Forbidden(
            "only the group owner can remove other members".into(),
        ));
    }
    if !conv.has_member(target_user_id) {
        return Err(AppError::NotFound(
            "user is not a member of this conversation".into(),
        ));
    }

    let updated = state
        .store
        .remove_conversation_member(conversation_id, auth.user.id, target_user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("conversation not found".into()))?;

    for &member_id in &updated.members {
        state.hub.send_to_user(
            member_id,
            ServerWsMessage::ConversationUpdated {
                conversation: updated.clone(),
            },
        );
    }
    state.hub.send_to_user(
        target_user_id,
        ServerWsMessage::ConversationRemoved { conversation_id },
    );

    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
pub(super) struct MarkReadRequest {
    seq: i64,
}

pub(super) async fn mark_conversation_read_http(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(conversation_id): Path<Uuid>,
    Json(req): Json<MarkReadRequest>,
) -> Result<Json<ReadCursor>, AppError> {
    let cursor = state
        .mark_conversation_read(auth.user.id, conversation_id, req.seq)
        .await?;
    Ok(Json(cursor))
}
