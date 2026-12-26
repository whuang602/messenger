use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::BufReader;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::cli::args::ConversationTarget;
use crate::cli::client::ApiClient;
use crate::cli::format::{
    format_history_for, format_local_time, format_message_line_for, group_display_name,
    sanitize_terminal_text,
};
use crate::cli::messages::{resolve_conversation_target, validate_message_body};
use crate::cli::session::SavedSession;
use crate::cli::{CliFailure, MAX_MESSAGE_BYTES, print_json_line, username_map};
use crate::models::{ClientWsMessage, Conversation, ConversationKind, ServerWsMessage};

use super::refresh_missing_user_for_frame;
use super::repl::{BoundedLine, BoundedLineReader, SlashOutcome, handle_slash_command};

pub(crate) async fn run_interactive_chat(
    api: &ApiClient,
    saved: &SavedSession,
    target: &ConversationTarget,
    history_limit: usize,
    json_output: bool,
) -> Result<(), CliFailure> {
    let resolved = resolve_conversation_target(api, saved, target).await?;
    let conv_id = resolved.conversation.id;
    let is_group = resolved.conversation.kind == ConversationKind::Group;
    let mut current_label = resolved.peer_label.clone();
    let mut current_member_count = resolved.conversation.members.len();

    let (users, convs) = tokio::join!(
        api.list_users(&saved.token),
        api.list_conversations(&saved.token)
    );
    let mut users_by_id = username_map(&users?, &saved.user);
    let mut convs_by_id: HashMap<Uuid, Conversation> = convs
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id, c.conversation))
        .collect();
    convs_by_id
        .entry(conv_id)
        .or_insert_with(|| resolved.conversation.clone());

    let mut oldest_seq: Option<i64> = None;
    let mut newest_seq: i64 = 0;

    if history_limit > 0 {
        let page = api
            .list_messages(
                &saved.token,
                conv_id,
                Some(history_limit),
                Some(i64::MAX),
                None,
            )
            .await?;
        if let Some(first) = page.messages.first() {
            oldest_seq = Some(first.seq);
        }
        if let Some(last) = page.messages.last() {
            newest_seq = last.seq;
            if last.seq > 0 {
                let _ = api.mark_read(&saved.token, conv_id, last.seq).await;
            }
        }
        if json_output {
            for msg in &page.messages {
                print_json_line(&json!({ "type": "history", "message": msg }))?;
            }
        } else if !page.messages.is_empty() {
            println!(
                "{}",
                format_history_for(
                    &current_label,
                    &page.messages,
                    page.has_more,
                    saved.user.id,
                    &users_by_id,
                    is_group,
                )
            );
        }
    }

    let ws_stream = api.connect_ws(&saved.token).await?;
    let (mut ws_sink, mut ws_read) = ws_stream.split();

    if !json_output {
        if is_group {
            let unit = if current_member_count == 1 {
                "member"
            } else {
                "members"
            };
            println!(
                "Connected to {} as @{} — chatting in [group] {} ({current_member_count} {unit}). Type a message or /help, /quit.",
                sanitize_terminal_text(api.base_url(), false),
                sanitize_terminal_text(&saved.user.username, false),
                sanitize_terminal_text(&current_label, false)
            );
        } else {
            println!(
                "Connected to {} as @{} — chatting with {}. Type a message or /help, /quit.",
                sanitize_terminal_text(api.base_url(), false),
                sanitize_terminal_text(&saved.user.username, false),
                sanitize_terminal_text(&current_label, false)
            );
        }
        let _ = io::stdout().flush();
    }

    let mut stdin_reader = BoundedLineReader::new(
        BufReader::new(tokio::io::stdin()),
        MAX_MESSAGE_BYTES + 2,
    );
    let mut pending_acks: HashSet<String> = HashSet::new();
    let mut removed_from_chat = false;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            maybe_frame = ws_read.next() => {
                match maybe_frame {
                    Some(Ok(WsMessage::Text(text))) => {
                        match serde_json::from_str::<ServerWsMessage>(&text) {
                            Ok(frame) => {
                                refresh_missing_user_for_frame(api, saved, &frame, &mut users_by_id).await;
                                match handle_chat_frame(
                                    &frame,
                                    conv_id,
                                    is_group,
                                    &mut current_label,
                                    &mut current_member_count,
                                    saved,
                                    &mut users_by_id,
                                    &mut convs_by_id,
                                    &mut pending_acks,
                                    &mut oldest_seq,
                                    &mut newest_seq,
                                    json_output,
                                )? {
                                    ChatFrameAction::None => {}
                                    ChatFrameAction::MarkRead(seq) => {
                                        let mark = ClientWsMessage::MarkRead {
                                            conversation_id: conv_id,
                                            seq,
                                        };
                                        if let Ok(encoded) = serde_json::to_string(&mark) {
                                            let _ = ws_sink.send(WsMessage::Text(encoded.into())).await;
                                        }
                                    }
                                    ChatFrameAction::ExitRemoved => {
                                        removed_from_chat = true;
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!(
                                    "warning: ignored malformed frame: {}",
                                    sanitize_terminal_text(&err.to_string(), false)
                                );
                            }
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => {
                        if !json_output {
                            eprintln!("Connection closed by server.");
                        }
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        return Err(CliFailure::error(format!("websocket error: {err}")));
                    }
                }
            }
            line_res = stdin_reader.next_line() => {
                match line_res {
                    Ok(BoundedLine::Line(raw_line)) => {
                        let line = raw_line.trim_end_matches('\r');
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if trimmed.starts_with('/') {
                            match handle_slash_command(
                                trimmed,
                                api,
                                saved,
                                conv_id,
                                is_group,
                                &current_label,
                                &users_by_id,
                                &mut oldest_seq,
                                &mut newest_seq,
                                &mut ws_sink,
                                json_output,
                            ).await? {
                                SlashOutcome::Continue => {}
                                SlashOutcome::Quit => break,
                            }
                            continue;
                        }
                        if let Err(err) = validate_message_body(line) {
                            eprintln!("error: {}", sanitize_terminal_text(&err.message, false));
                            continue;
                        }
                        let client_msg_id = Uuid::new_v4().to_string();
                        let frame = ClientWsMessage::SendMessage {
                            client_msg_id: Some(client_msg_id.clone()),
                            recipient_id: None,
                            conversation_id: Some(conv_id),
                            body: line.to_string(),
                            content_type: None,
                            attachment_id: None,
                        };
                        let encoded = serde_json::to_string(&frame)
                            .map_err(|err| CliFailure::error(err.to_string()))?;
                        ws_sink
                            .send(WsMessage::Text(encoded.into()))
                            .await
                            .map_err(|err| CliFailure::error(format!("failed to send frame: {err}")))?;
                        pending_acks.insert(client_msg_id);
                    }
                    Ok(BoundedLine::TooLong) => {
                        eprintln!("error: message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes");
                        continue;
                    }
                    Ok(BoundedLine::Eof) => break,
                    Err(err) => {
                        return Err(CliFailure::error(format!("stdin read error: {err}")));
                    }
                }
            }
        }
    }

    // Drain any in-flight message acknowledgments briefly before closing the socket.
    if !removed_from_chat {
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !pending_acks.is_empty() {
            let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, ws_read.next()).await {
                Ok(Some(Ok(WsMessage::Text(text)))) => {
                    if let Ok(frame) = serde_json::from_str::<ServerWsMessage>(&text) {
                        let action = handle_chat_frame(
                            &frame,
                            conv_id,
                            is_group,
                            &mut current_label,
                            &mut current_member_count,
                            saved,
                            &mut users_by_id,
                            &mut convs_by_id,
                            &mut pending_acks,
                            &mut oldest_seq,
                            &mut newest_seq,
                            json_output,
                        )?;
                        if matches!(action, ChatFrameAction::ExitRemoved) {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    let _ = ws_sink.send(WsMessage::Close(None)).await;
    Ok(())
}

enum ChatFrameAction {
    None,
    MarkRead(i64),
    ExitRemoved,
}

#[allow(clippy::too_many_arguments)]
fn handle_chat_frame(
    frame: &ServerWsMessage,
    conv_id: Uuid,
    is_group: bool,
    current_label: &mut String,
    current_member_count: &mut usize,
    saved: &SavedSession,
    users_by_id: &mut HashMap<Uuid, String>,
    convs_by_id: &mut HashMap<Uuid, Conversation>,
    pending_acks: &mut HashSet<String>,
    oldest_seq: &mut Option<i64>,
    newest_seq: &mut i64,
    json_output: bool,
) -> Result<ChatFrameAction, CliFailure> {
    if json_output {
        print_json_line(frame)?;
    }

    match frame {
        ServerWsMessage::Connected { user } => {
            users_by_id.insert(user.id, user.username.clone());
        }
        ServerWsMessage::MessageAck {
            client_msg_id,
            message,
        } => {
            if let Some(cid) = client_msg_id {
                pending_acks.remove(cid);
            }
            if message.conversation_id == conv_id {
                update_seq_bounds(oldest_seq, newest_seq, message.seq);
                if !json_output {
                    println!(
                        "{}",
                        format_message_line_for(message, saved.user.id, users_by_id, is_group)
                    );
                    let _ = io::stdout().flush();
                }
            }
        }
        ServerWsMessage::Message { message } => {
            if message.conversation_id == conv_id {
                update_seq_bounds(oldest_seq, newest_seq, message.seq);
                if !json_output {
                    println!(
                        "{}",
                        format_message_line_for(message, saved.user.id, users_by_id, is_group)
                    );
                    let _ = io::stdout().flush();
                }
                if message.sender_id != saved.user.id && message.seq > 0 {
                    return Ok(ChatFrameAction::MarkRead(message.seq));
                }
            } else if !json_output {
                let sender = users_by_id
                    .get(&message.sender_id)
                    .map(|n| format!("@{}", sanitize_terminal_text(n, false)))
                    .unwrap_or_else(|| message.sender_id.to_string()[..8].to_string());
                let safe_body = sanitize_terminal_text(&message.body, false);
                let rendered = match &message.attachment {
                    Some(att) => {
                        let name = sanitize_terminal_text(&att.filename, false);
                        let size = crate::cli::format::format_bytes(
                            u64::try_from(att.byte_size).ok(),
                        );
                        let tag = format!("[image: {name} ({size}) id={}]", att.id);
                        if safe_body.is_empty() {
                            tag
                        } else {
                            format!("{tag} {safe_body}")
                        }
                    }
                    None => safe_body,
                };
                if let Some(other_conv) = convs_by_id.get(&message.conversation_id)
                    && other_conv.kind == ConversationKind::Group
                {
                    println!(
                        "[other group {} {sender} #{}]: {rendered}",
                        group_display_name(other_conv),
                        message.seq
                    );
                } else {
                    println!("[other chat {sender} #{}]: {rendered}", message.seq);
                }
                let _ = io::stdout().flush();
            }
        }
        ServerWsMessage::Delivered {
            message_id,
            conversation_id,
            delivered_at,
        } => {
            if !is_group && *conversation_id == conv_id && !json_output {
                println!(
                    "  ✓✓ delivered ({}) at {}",
                    &message_id.to_string()[..8],
                    format_local_time(*delivered_at)
                );
                let _ = io::stdout().flush();
            }
        }
        ServerWsMessage::ReadUpdated { .. } => {}
        ServerWsMessage::ConversationUpdated { conversation } => {
            convs_by_id.insert(conversation.id, conversation.clone());
            if conversation.id == conv_id {
                let new_label = group_display_name(conversation);
                let new_count = conversation.members.len();
                let renamed = new_label != *current_label;
                *current_label = new_label.clone();
                *current_member_count = new_count;
                if !conversation.has_member(saved.user.id) {
                    if !json_output {
                        println!(
                            "[group removed] you are no longer a member of \"{}\" — exiting chat.",
                            sanitize_terminal_text(&new_label, false)
                        );
                        let _ = io::stdout().flush();
                    }
                    return Ok(ChatFrameAction::ExitRemoved);
                }
                if !json_output {
                    let unit = if new_count == 1 { "member" } else { "members" };
                    if renamed {
                        println!(
                            "[group updated] renamed to \"{}\" ({new_count} {unit})",
                            sanitize_terminal_text(&new_label, false)
                        );
                    } else {
                        println!(
                            "[group updated] \"{}\" ({new_count} {unit})",
                            sanitize_terminal_text(&new_label, false)
                        );
                    }
                    let _ = io::stdout().flush();
                }
            }
        }
        ServerWsMessage::ConversationRemoved { conversation_id } => {
            convs_by_id.remove(conversation_id);
            if *conversation_id == conv_id {
                if !json_output {
                    println!(
                        "[group removed] you are no longer a member of \"{}\" — exiting chat.",
                        sanitize_terminal_text(current_label, false)
                    );
                    let _ = io::stdout().flush();
                }
                return Ok(ChatFrameAction::ExitRemoved);
            }
        }
        ServerWsMessage::Pong => {
            if !json_output {
                println!("pong");
                let _ = io::stdout().flush();
            }
        }
        ServerWsMessage::Error {
            client_msg_id,
            code,
            message,
        } => {
            if let Some(cid) = client_msg_id {
                pending_acks.remove(cid);
            }
            if !json_output {
                eprintln!(
                    "server error ({}): {}",
                    sanitize_terminal_text(code, false),
                    sanitize_terminal_text(message, false)
                );
            }
        }
    }
    Ok(ChatFrameAction::None)
}

pub(super) fn update_seq_bounds(oldest: &mut Option<i64>, newest: &mut i64, seq: i64) {
    if seq <= 0 {
        return;
    }
    *oldest = Some(oldest.map_or(seq, |cur| cur.min(seq)));
    *newest = (*newest).max(seq);
}
