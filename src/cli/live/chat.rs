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
    render_message_body, resolve_sender_handle, sanitize_terminal_text,
};
use crate::cli::messages::{resolve_conversation_target, validate_message_body};
use crate::cli::session::SavedSession;
use crate::cli::{CliFailure, MAX_MESSAGE_BYTES, print_json_line, username_map};
use crate::models::{ClientWsMessage, Conversation, ConversationKind, ServerWsMessage};

use super::refresh_missing_user_for_frame;
use super::repl::{BoundedLine, BoundedLineReader, SlashOutcome, handle_slash_command};

pub(super) struct ChatSessionState {
    pub(super) conv_id: Uuid,
    pub(super) is_group: bool,
    pub(super) current_label: String,
    pub(super) current_member_count: usize,
    pub(super) users_by_id: HashMap<Uuid, String>,
    pub(super) convs_by_id: HashMap<Uuid, Conversation>,
    pub(super) pending_acks: HashSet<String>,
    pub(super) oldest_seq: Option<i64>,
    pub(super) newest_seq: i64,
    pub(super) json_output: bool,
}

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

    let (users, convs) = tokio::join!(
        api.list_users(&saved.token),
        api.list_conversations(&saved.token)
    );
    let users_by_id = username_map(&users?, &saved.user);
    let mut convs_by_id: HashMap<Uuid, Conversation> = convs
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id, c.conversation))
        .collect();
    convs_by_id
        .entry(conv_id)
        .or_insert_with(|| resolved.conversation.clone());

    let mut state = ChatSessionState {
        conv_id,
        is_group,
        current_label: resolved.peer_label.clone(),
        current_member_count: resolved.conversation.members.len(),
        users_by_id,
        convs_by_id,
        pending_acks: HashSet::new(),
        oldest_seq: None,
        newest_seq: 0,
        json_output,
    };

    if history_limit > 0 {
        let page = api
            .list_messages(
                &saved.token,
                state.conv_id,
                Some(history_limit),
                Some(i64::MAX),
                None,
            )
            .await?;
        if let Some(first) = page.messages.first() {
            state.oldest_seq = Some(first.seq);
        }
        if let Some(last) = page.messages.last() {
            state.newest_seq = last.seq;
            if last.seq > 0 {
                let _ = api.mark_read(&saved.token, state.conv_id, last.seq).await;
            }
        }
        if state.json_output {
            for msg in &page.messages {
                print_json_line(&json!({ "type": "history", "message": msg }))?;
            }
        } else if !page.messages.is_empty() {
            println!(
                "{}",
                format_history_for(
                    &state.current_label,
                    &page.messages,
                    page.has_more,
                    saved.user.id,
                    &state.users_by_id,
                    state.is_group,
                )
            );
        }
    }

    let ws_stream = api.connect_ws(&saved.token).await?;
    let (mut ws_sink, mut ws_read) = ws_stream.split();

    if !state.json_output {
        if state.is_group {
            let unit = if state.current_member_count == 1 {
                "member"
            } else {
                "members"
            };
            println!(
                "Connected to {} as @{} — chatting in [group] {} ({} {unit}). Type a message or /help, /quit.",
                sanitize_terminal_text(api.base_url(), false),
                sanitize_terminal_text(&saved.user.username, false),
                sanitize_terminal_text(&state.current_label, false),
                state.current_member_count,
            );
        } else {
            println!(
                "Connected to {} as @{} — chatting with {}. Type a message or /help, /quit.",
                sanitize_terminal_text(api.base_url(), false),
                sanitize_terminal_text(&saved.user.username, false),
                sanitize_terminal_text(&state.current_label, false)
            );
        }
        let _ = io::stdout().flush();
    }

    let mut stdin_reader = BoundedLineReader::new(
        BufReader::new(tokio::io::stdin()),
        MAX_MESSAGE_BYTES + 2,
    );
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
                                refresh_missing_user_for_frame(api, saved, &frame, &mut state.users_by_id).await;
                                match handle_chat_frame(&frame, saved, &mut state)? {
                                    ChatFrameAction::None => {}
                                    ChatFrameAction::MarkRead(seq) => {
                                        let mark = ClientWsMessage::MarkRead {
                                            conversation_id: state.conv_id,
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
                        if !state.json_output {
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
                                &mut state,
                                &mut ws_sink,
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
                            conversation_id: Some(state.conv_id),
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
                        state.pending_acks.insert(client_msg_id);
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
        while !state.pending_acks.is_empty() {
            let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, ws_read.next()).await {
                Ok(Some(Ok(WsMessage::Text(text)))) => {
                    if let Ok(frame) = serde_json::from_str::<ServerWsMessage>(&text) {
                        let action = handle_chat_frame(&frame, saved, &mut state)?;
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

fn handle_chat_frame(
    frame: &ServerWsMessage,
    saved: &SavedSession,
    state: &mut ChatSessionState,
) -> Result<ChatFrameAction, CliFailure> {
    if state.json_output {
        print_json_line(frame)?;
    }

    match frame {
        ServerWsMessage::Connected { user } => {
            state.users_by_id.insert(user.id, user.username.clone());
        }
        ServerWsMessage::MessageAck {
            client_msg_id,
            message,
        } => {
            if let Some(cid) = client_msg_id {
                state.pending_acks.remove(cid);
            }
            if message.conversation_id == state.conv_id {
                update_seq_bounds(&mut state.oldest_seq, &mut state.newest_seq, message.seq);
                if !state.json_output {
                    println!(
                        "{}",
                        format_message_line_for(
                            message,
                            saved.user.id,
                            &state.users_by_id,
                            state.is_group,
                        )
                    );
                    let _ = io::stdout().flush();
                }
            }
        }
        ServerWsMessage::Message { message } => {
            if message.conversation_id == state.conv_id {
                update_seq_bounds(&mut state.oldest_seq, &mut state.newest_seq, message.seq);
                if !state.json_output {
                    println!(
                        "{}",
                        format_message_line_for(
                            message,
                            saved.user.id,
                            &state.users_by_id,
                            state.is_group,
                        )
                    );
                    let _ = io::stdout().flush();
                }
                if message.sender_id != saved.user.id && message.seq > 0 {
                    return Ok(ChatFrameAction::MarkRead(message.seq));
                }
            } else if !state.json_output {
                let sender = resolve_sender_handle(message.sender_id, &state.users_by_id);
                let rendered = render_message_body(message, false);
                if let Some(other_conv) = state.convs_by_id.get(&message.conversation_id)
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
            if !state.is_group && *conversation_id == state.conv_id && !state.json_output {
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
            state
                .convs_by_id
                .insert(conversation.id, conversation.clone());
            if conversation.id == state.conv_id {
                let new_label = group_display_name(conversation);
                let new_count = conversation.members.len();
                let renamed = new_label != state.current_label;
                state.current_label = new_label.clone();
                state.current_member_count = new_count;
                if !conversation.has_member(saved.user.id) {
                    if !state.json_output {
                        println!(
                            "[group removed] you are no longer a member of \"{}\" — exiting chat.",
                            sanitize_terminal_text(&new_label, false)
                        );
                        let _ = io::stdout().flush();
                    }
                    return Ok(ChatFrameAction::ExitRemoved);
                }
                if !state.json_output {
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
            state.convs_by_id.remove(conversation_id);
            if *conversation_id == state.conv_id {
                if !state.json_output {
                    println!(
                        "[group removed] you are no longer a member of \"{}\" — exiting chat.",
                        sanitize_terminal_text(&state.current_label, false)
                    );
                    let _ = io::stdout().flush();
                }
                return Ok(ChatFrameAction::ExitRemoved);
            }
        }
        ServerWsMessage::EpochRotated { .. }
        | ServerWsMessage::E2eeIdentityChanged { .. }
        | ServerWsMessage::E2eeDeviceChanged { .. } => {}
        ServerWsMessage::Pong => {
            if !state.json_output {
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
                state.pending_acks.remove(cid);
            }
            if !state.json_output {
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
