use std::collections::HashMap;
use std::io::{self, Write};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::cli::client::ApiClient;
use crate::cli::format::{
    format_local_time, format_message_line, format_watch_group_message, group_display_name,
    sanitize_terminal_text,
};
use crate::cli::session::SavedSession;
use crate::cli::{CliFailure, print_json_line, username_map};
use crate::models::{Conversation, ConversationKind, ServerWsMessage};

use super::refresh_missing_user_for_frame;

pub(crate) async fn run_watch(
    api: &ApiClient,
    saved: &SavedSession,
    json_output: bool,
) -> Result<(), CliFailure> {
    let (users_res, convs_res) = tokio::join!(
        api.list_users(&saved.token),
        api.list_conversations(&saved.token)
    );
    let mut users_by_id = username_map(&users_res.unwrap_or_default(), &saved.user);
    let mut convs_by_id: HashMap<Uuid, Conversation> = convs_res
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id, c.conversation))
        .collect();

    let ws_stream = api.connect_ws(&saved.token).await?;
    let (mut ws_sink, mut ws_read) = ws_stream.split();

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
                                if json_output {
                                    print_json_line(&frame)?;
                                } else {
                                    refresh_missing_user_for_frame(api, saved, &frame, &mut users_by_id).await;
                                    match &frame {
                                        ServerWsMessage::Connected { user } => {
                                            users_by_id.insert(user.id, user.username.clone());
                                            println!(
                                                "connected as @{} ({})",
                                                sanitize_terminal_text(&user.username, false),
                                                user.id
                                            );
                                        }
                                        ServerWsMessage::Message { message }
                                        | ServerWsMessage::MessageAck { message, .. } => {
                                            let is_ack = matches!(frame, ServerWsMessage::MessageAck { .. });
                                            if !convs_by_id.contains_key(&message.conversation_id)
                                                && let Ok(convs) = api.list_conversations(&saved.token).await
                                            {
                                                for c in convs {
                                                    convs_by_id.insert(c.id, c.conversation);
                                                }
                                            }
                                            let is_group = convs_by_id
                                                .get(&message.conversation_id)
                                                .map(|c| c.kind == ConversationKind::Group)
                                                .unwrap_or(message.recipient_id.is_none());
                                            if is_group {
                                                let group_name = convs_by_id
                                                    .get(&message.conversation_id)
                                                    .map(group_display_name)
                                                    .unwrap_or_else(|| message.conversation_id.to_string()[..8].to_string());
                                                let rendered = format_watch_group_message(&group_name, message, &users_by_id);
                                                if is_ack {
                                                    println!("[ack] {rendered}");
                                                } else {
                                                    println!("{rendered}");
                                                }
                                            } else {
                                                let tag = if is_ack { "ack" } else { "conv" };
                                                println!(
                                                    "[{tag} {}] {}",
                                                    &message.conversation_id.to_string()[..8],
                                                    format_message_line(message, saved.user.id, &users_by_id)
                                                );
                                            }
                                        }
                                        ServerWsMessage::Delivered { message_id, conversation_id, delivered_at } => {
                                            println!(
                                                "[delivered {}] {} at {}",
                                                &conversation_id.to_string()[..8],
                                                &message_id.to_string()[..8],
                                                format_local_time(*delivered_at)
                                            );
                                        }
                                        ServerWsMessage::ReadUpdated { conversation_id, last_read_seq, .. } => {
                                            println!(
                                                "[read {}] last_read_seq=#{last_read_seq}",
                                                &conversation_id.to_string()[..8]
                                            );
                                        }
                                        ServerWsMessage::ConversationUpdated { conversation } => {
                                            convs_by_id.insert(conversation.id, conversation.clone());
                                            if conversation.kind == ConversationKind::Group {
                                                let unit = if conversation.members.len() == 1 {
                                                    "member"
                                                } else {
                                                    "members"
                                                };
                                                println!(
                                                    "[group updated] [{}] ({} {unit}, id={})",
                                                    group_display_name(conversation),
                                                    conversation.members.len(),
                                                    &conversation.id.to_string()[..8]
                                                );
                                            } else {
                                                println!(
                                                    "[conv updated {}] direct ({} members)",
                                                    &conversation.id.to_string()[..8],
                                                    conversation.members.len()
                                                );
                                            }
                                        }
                                        ServerWsMessage::ConversationRemoved { conversation_id } => {
                                            let removed = convs_by_id.remove(conversation_id);
                                            if let Some(conv) = removed
                                                && conv.kind == ConversationKind::Group
                                            {
                                                println!(
                                                    "[group removed] [{}] (id={})",
                                                    group_display_name(&conv),
                                                    &conversation_id.to_string()[..8]
                                                );
                                            } else {
                                                println!(
                                                    "[group removed] (id={})",
                                                    &conversation_id.to_string()[..8]
                                                );
                                            }
                                        }
                                        ServerWsMessage::EpochRotated {
                                            conversation_id,
                                            epoch,
                                            ..
                                        } => {
                                            println!(
                                                "[e2ee] conversation {} rotated to epoch {}",
                                                &conversation_id.to_string()[..8],
                                                epoch
                                            );
                                        }
                                        ServerWsMessage::E2eeIdentityChanged { user_id, .. } => {
                                            println!(
                                                "[e2ee] identity key changed for user {}",
                                                &user_id.to_string()[..8]
                                            );
                                        }
                                        ServerWsMessage::E2eeDeviceChanged {
                                            user_id,
                                            device_id,
                                            action,
                                        } => {
                                            println!(
                                                "[e2ee] device {} {} for user {}",
                                                &device_id.to_string()[..8],
                                                sanitize_terminal_text(action, false),
                                                &user_id.to_string()[..8]
                                            );
                                        }
                                        ServerWsMessage::Pong => println!("pong"),
                                        ServerWsMessage::Error { code, message, .. } => {
                                            eprintln!(
                                                "server error ({}): {}",
                                                sanitize_terminal_text(code, false),
                                                sanitize_terminal_text(message, false)
                                            );
                                        }
                                    }
                                    let _ = io::stdout().flush();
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
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        return Err(CliFailure::error(format!("websocket error: {err}")));
                    }
                }
            }
        }
    }

    let _ = ws_sink.send(WsMessage::Close(None)).await;
    Ok(())
}
