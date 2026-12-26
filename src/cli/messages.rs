use std::io::{self, Read};
use std::path::PathBuf;

use serde_json::json;
use uuid::Uuid;

use crate::cli::args::ConversationTarget;
use crate::cli::client::ApiClient;
use crate::cli::format::{
    format_conversations, format_history_for, group_display_name, sanitize_terminal_text,
};
use crate::cli::session::SavedSession;
use crate::models::{
    Conversation, ConversationKind, MAX_IMAGE_BYTES, detect_image_content_type,
    has_visible_message_content, normalize_username, sha256_hex,
};

use super::groups::resolve_group;
use super::{
    CliContext, CliFailure, DEFAULT_HISTORY_LIMIT, MAX_MESSAGE_BYTES, print_json, username_map,
};

pub(super) struct ResolvedTarget {
    pub(super) conversation: Conversation,
    pub(super) peer_label: String,
}

pub(super) async fn run_chats(ctx: &CliContext) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let (users, convs) = tokio::try_join!(
        api.list_users(&saved.token),
        api.list_conversations(&saved.token)
    )?;
    let users_by_id = username_map(&users, &saved.user);
    if ctx.json_output {
        print_json(&json!({ "conversations": convs }))?;
    } else {
        println!("{}", format_conversations(&convs, saved.user.id, &users_by_id));
    }
    Ok(0)
}

pub(super) async fn run_send(
    ctx: &CliContext,
    target: ConversationTarget,
    body: Option<String>,
    image: Option<PathBuf>,
    read_stdin: bool,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;

    // Validate and load the local image before reading stdin or making network requests.
    let prepared_image = if let Some(file) = image {
        let meta = std::fs::metadata(&file).map_err(|err| {
            CliFailure::error(format!("failed to read '{}': {err}", file.display()))
        })?;
        if meta.len() == 0 {
            return Err(CliFailure::error("image file is empty"));
        }
        if meta.len() > MAX_IMAGE_BYTES as u64 {
            return Err(CliFailure::error(format!(
                "image file exceeds maximum size of {MAX_IMAGE_BYTES} bytes"
            )));
        }
        let bytes = std::fs::read(&file).map_err(|err| {
            CliFailure::error(format!("failed to read '{}': {err}", file.display()))
        })?;
        let content_type = detect_image_content_type(&bytes).ok_or_else(|| {
            CliFailure::error(
                "unsupported or invalid image format; supported formats: PNG, JPEG, GIF, WebP",
            )
        })?;
        let local_sha256 = sha256_hex(&bytes);
        let local_len = bytes.len();
        let filename = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("image")
            .to_string();
        Some((filename, content_type, bytes, local_sha256, local_len))
    } else {
        None
    };

    let body = if let Some(text) = body {
        text
    } else if read_stdin {
        read_message_from_stdin()?
    } else {
        String::new()
    };

    if prepared_image.is_none() || !body.is_empty() {
        validate_message_body(&body)?;
    }

    let resolved = resolve_conversation_target(&api, &saved, &target).await?;
    let is_group = resolved.conversation.kind == ConversationKind::Group;
    let client_msg_id = Uuid::new_v4().to_string();

    let (msg, uploaded_meta) = if let Some((
        filename,
        content_type,
        bytes,
        local_sha256,
        local_len,
    )) = prepared_image
    {
        let uploaded = api
            .upload_image(
                &saved.token,
                resolved.conversation.id,
                &filename,
                content_type,
                bytes,
            )
            .await?;
        if uploaded.sha256 != local_sha256 || uploaded.byte_size as usize != local_len {
            return Err(CliFailure::error(format!(
                "uploaded image verification failed (expected {local_len} B / {local_sha256}, server stored {} B / {})",
                uploaded.byte_size, uploaded.sha256
            )));
        }
        let msg = api
            .send_message_with_attachment(
                &saved.token,
                resolved.conversation.id,
                &body,
                Some(uploaded.id),
                Some(&client_msg_id),
            )
            .await?;
        (msg, Some(uploaded))
    } else {
        let msg = api
            .send_message(
                &saved.token,
                resolved.conversation.id,
                &body,
                Some(&client_msg_id),
            )
            .await?;
        (msg, None)
    };

    if ctx.json_output {
        print_json(&msg)?;
    } else if is_group {
        let safe_group = sanitize_terminal_text(&resolved.peer_label, false);
        if let Some(uploaded) = uploaded_meta {
            println!(
                "Sent image {} ({} · sha256:{}) to [group] {} (#{})",
                sanitize_terminal_text(&uploaded.filename, false),
                crate::cli::format::format_bytes(u64::try_from(uploaded.byte_size).ok()),
                &uploaded.sha256[..12],
                safe_group,
                msg.seq
            );
        } else {
            println!("Sent to [group] {} (#{})", safe_group, msg.seq);
        }
    } else {
        let status = if msg.delivered_at.is_some() {
            "✓✓ delivered"
        } else {
            "✓ sent"
        };
        if let Some(uploaded) = uploaded_meta {
            println!(
                "Sent image {} ({} · sha256:{}) to {} (#{} · {status})",
                sanitize_terminal_text(&uploaded.filename, false),
                crate::cli::format::format_bytes(u64::try_from(uploaded.byte_size).ok()),
                &uploaded.sha256[..12],
                sanitize_terminal_text(&resolved.peer_label, false),
                msg.seq
            );
        } else {
            println!(
                "Sent to {} (#{} · {status})",
                sanitize_terminal_text(&resolved.peer_label, false),
                msg.seq
            );
        }
    }
    Ok(0)
}

pub(super) async fn run_download(
    ctx: &CliContext,
    attachment_id: String,
    output: PathBuf,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let att_uuid = Uuid::parse_str(attachment_id.trim())
        .map_err(|_| CliFailure::error(format!("invalid attachment UUID '{attachment_id}'")))?;
    let downloaded = api.download_attachment(&saved.token, att_uuid).await?;
    std::fs::write(&output, &downloaded.data).map_err(|err| {
        CliFailure::error(format!("failed to write '{}': {err}", output.display()))
    })?;

    if ctx.json_output {
        print_json(&json!({
            "attachment_id": att_uuid,
            "output": output.display().to_string(),
            "content_type": downloaded.content_type,
            "byte_size": downloaded.data.len(),
            "sha256": downloaded.sha256,
        }))?;
    } else {
        println!(
            "Downloaded {} ({} · sha256:{}) to {}",
            att_uuid,
            crate::cli::format::format_bytes(Some(downloaded.data.len() as u64)),
            &downloaded.sha256[..12],
            sanitize_terminal_text(&output.display().to_string(), false)
        );
    }
    Ok(0)
}

pub(super) async fn run_history(
    ctx: &CliContext,
    target: ConversationTarget,
    limit: Option<usize>,
    before_seq: Option<i64>,
    after_seq: Option<i64>,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let resolved = resolve_conversation_target(&api, &saved, &target).await?;
    let is_group = resolved.conversation.kind == ConversationKind::Group;
    let users = api.list_users(&saved.token).await?;
    let users_by_id = username_map(&users, &saved.user);

    // When no explicit cursor is passed, fetch the newest page using `before_seq = i64::MAX`
    // so long conversations immediately show recent context instead of seq #1..50.
    let (eff_before, eff_after) = if before_seq.is_none() && after_seq.is_none() {
        (Some(i64::MAX), None)
    } else {
        (before_seq, after_seq)
    };
    let page = api
        .list_messages(
            &saved.token,
            resolved.conversation.id,
            Some(limit.unwrap_or(DEFAULT_HISTORY_LIMIT)),
            eff_before,
            eff_after,
        )
        .await?;

    if let Some(last) = page.messages.last()
        && last.seq > 0
    {
        let _ = api
            .mark_read(&saved.token, resolved.conversation.id, last.seq)
            .await;
    }

    if ctx.json_output {
        print_json(&page)?;
    } else {
        println!(
            "{}",
            format_history_for(
                &resolved.peer_label,
                &page.messages,
                page.has_more,
                saved.user.id,
                &users_by_id,
                is_group,
            )
        );
    }
    Ok(0)
}

pub(super) async fn run_read(
    ctx: &CliContext,
    target: ConversationTarget,
    seq: Option<i64>,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let resolved = resolve_conversation_target(&api, &saved, &target).await?;
    let is_group = resolved.conversation.kind == ConversationKind::Group;
    let target_seq = seq.unwrap_or(resolved.conversation.last_seq);
    let cursor = api
        .mark_read(&saved.token, resolved.conversation.id, target_seq)
        .await?;
    if ctx.json_output {
        print_json(&cursor)?;
    } else if is_group {
        println!(
            "Marked [group] {} read through #{}",
            sanitize_terminal_text(&resolved.peer_label, false),
            cursor.last_read_seq
        );
    } else {
        println!(
            "Marked {} read through #{}",
            sanitize_terminal_text(&resolved.peer_label, false),
            cursor.last_read_seq
        );
    }
    Ok(0)
}

pub(super) async fn resolve_conversation_target(
    api: &ApiClient,
    saved: &SavedSession,
    target: &ConversationTarget,
) -> Result<ResolvedTarget, CliFailure> {
    match target {
        ConversationTarget::Group(group_ref) => {
            let group = resolve_group(api, saved, group_ref).await?;
            let peer_label = group_display_name(&group.conversation);
            Ok(ResolvedTarget {
                conversation: group.conversation,
                peer_label,
            })
        }
        ConversationTarget::DirectOrId(raw) => resolve_target(api, saved, raw).await,
    }
}

async fn resolve_target(
    api: &ApiClient,
    saved: &SavedSession,
    raw_target: &str,
) -> Result<ResolvedTarget, CliFailure> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(CliFailure::error("target cannot be empty"));
    }

    if let Some(username_raw) = trimmed.strip_prefix('@') {
        let username = normalize_username(username_raw).map_err(CliFailure::error)?;
        let conv = api.create_direct_by_username(&saved.token, &username).await?;
        return Ok(ResolvedTarget {
            conversation: conv,
            peer_label: format!("@{username}"),
        });
    }

    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        let convs = api.list_conversations(&saved.token).await?;
        if let Some(existing) = convs.into_iter().find(|c| c.id == uuid) {
            let peer_label = if existing.kind == ConversationKind::Group {
                group_display_name(&existing.conversation)
            } else {
                let users = api.list_users(&saved.token).await.unwrap_or_default();
                let users_by_id = username_map(&users, &saved.user);
                existing
                    .other_direct_member(saved.user.id)
                    .and_then(|id| users_by_id.get(&id).map(|name| format!("@{name}")))
                    .unwrap_or_else(|| existing.id.to_string())
            };
            return Ok(ResolvedTarget {
                conversation: existing.conversation,
                peer_label,
            });
        }
        let conv = api.create_direct_by_user_id(&saved.token, uuid).await?;
        let users = api.list_users(&saved.token).await.unwrap_or_default();
        let users_by_id = username_map(&users, &saved.user);
        let peer_label = users_by_id
            .get(&uuid)
            .map(|name| format!("@{name}"))
            .unwrap_or_else(|| uuid.to_string());
        return Ok(ResolvedTarget {
            conversation: conv,
            peer_label,
        });
    }

    let username = normalize_username(trimmed).map_err(CliFailure::error)?;
    let conv = api.create_direct_by_username(&saved.token, &username).await?;
    Ok(ResolvedTarget {
        conversation: conv,
        peer_label: format!("@{username}"),
    })
}

pub(super) fn validate_message_body(body: &str) -> Result<(), CliFailure> {
    if body.contains('\0') {
        return Err(CliFailure::error(
            "message body must not contain NUL bytes",
        ));
    }
    if !has_visible_message_content(body) {
        return Err(CliFailure::error("message body cannot be empty"));
    }
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(CliFailure::error(format!(
            "message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn read_message_from_stdin() -> Result<String, CliFailure> {
    let mut bytes = Vec::new();
    io::stdin()
        .take((MAX_MESSAGE_BYTES + 3) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| CliFailure::error(format!("failed to read message from stdin: {err}")))?;
    if bytes.len() > MAX_MESSAGE_BYTES + 2 {
        return Err(CliFailure::error(format!(
            "message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
        )));
    }
    let buf = String::from_utf8(bytes)
        .map_err(|err| CliFailure::error(format!("message from stdin is not valid UTF-8: {err}")))?;
    // Trim a single trailing newline produced by `echo` / heredocs.
    let trimmed = buf
        .strip_suffix("\r\n")
        .or_else(|| buf.strip_suffix('\n'))
        .unwrap_or(&buf);
    Ok(trimmed.to_string())
}
