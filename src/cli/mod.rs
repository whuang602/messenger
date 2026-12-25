pub mod args;
pub mod client;
pub mod format;
pub mod session;

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::cli::args::{
    Command, DEFAULT_PROFILE, DEFAULT_SERVER_URL, GlobalOptions, help_text, parse_args,
};
use crate::cli::client::{ApiClient, ClientError, normalize_server_url};
use crate::cli::format::{
    format_audit_report, format_conversations, format_health, format_history, format_local_time,
    format_message_line, format_users, format_validation_stats,
};
use crate::cli::session::{
    SavedSession, default_config_dir, delete_session, load_session, save_session, validate_profile,
};
use crate::models::{ClientWsMessage, Conversation, ServerWsMessage, normalize_username};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const DEFAULT_HISTORY_LIMIT: usize = 50;

#[derive(Debug)]
struct CliFailure {
    exit_code: u8,
    message: String,
}

impl CliFailure {
    fn error(message: impl Into<String>) -> Self {
        Self {
            exit_code: 1,
            message: message.into(),
        }
    }

    fn code(exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
        }
    }
}

impl From<ClientError> for CliFailure {
    fn from(err: ClientError) -> Self {
        Self::error(err.to_string())
    }
}

impl From<String> for CliFailure {
    fn from(message: String) -> Self {
        Self::error(message)
    }
}

pub async fn run_from_env() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match run(raw_args).await {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("error: {}", failure.message);
            }
            ExitCode::from(failure.exit_code)
        }
    }
}

async fn run(raw_args: Vec<String>) -> Result<u8, CliFailure> {
    let parsed = parse_args(raw_args).map_err(CliFailure::error)?;

    match parsed.command {
        Command::Help(topic) => {
            print!("{}", help_text(topic.as_deref()));
            return Ok(0);
        }
        Command::Version => {
            println!("messenger {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        _ => {}
    }

    let config_dir = resolve_config_dir(&parsed.global)?;
    let profile = resolve_profile(&parsed.global)?;
    let explicit_server = resolve_explicit_server(&parsed.global)?;
    let json_output = parsed.global.json;

    match parsed.command {
        Command::Health => {
            let server_url = explicit_server
                .or_else(|| {
                    load_session(&config_dir, &profile)
                        .ok()
                        .flatten()
                        .map(|s| s.server_url)
                })
                .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = ApiClient::new(&server_url)?;
            let (status, health) = api.health().await?;
            if json_output {
                print_json(&health)?;
            } else {
                println!("{}", format_health(api.base_url(), &health));
            }
            Ok(if status.is_success() { 0 } else { 1 })
        }

        Command::Register { username } => {
            let normalized = normalize_username(&username).map_err(CliFailure::error)?;
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = ApiClient::new(&server_url)?;
            let auth = api.register(&normalized).await?;
            let saved = SavedSession {
                server_url: api.base_url().to_string(),
                token: auth.token.clone(),
                user: auth.user.clone(),
            };
            let path = save_session(&config_dir, &profile, &saved)?;
            if json_output {
                print_json(&json!({
                    "profile": profile,
                    "server_url": saved.server_url,
                    "user": saved.user,
                    "session_file": path,
                }))?;
            } else {
                println!(
                    "Registered @{} (id: {}) on {} [profile: {}]",
                    saved.user.username, saved.user.id, saved.server_url, profile
                );
            }
            Ok(0)
        }

        Command::Login { username } => {
            let normalized = normalize_username(&username).map_err(CliFailure::error)?;
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = ApiClient::new(&server_url)?;
            let auth = api.login(&normalized).await?;
            let saved = SavedSession {
                server_url: api.base_url().to_string(),
                token: auth.token.clone(),
                user: auth.user.clone(),
            };
            let path = save_session(&config_dir, &profile, &saved)?;
            if json_output {
                print_json(&json!({
                    "profile": profile,
                    "server_url": saved.server_url,
                    "user": saved.user,
                    "session_file": path,
                }))?;
            } else {
                println!(
                    "Signed in as @{} (id: {}) on {} [profile: {}]",
                    saved.user.username, saved.user.id, saved.server_url, profile
                );
            }
            Ok(0)
        }

        Command::Logout => {
            let Some(saved) = load_session(&config_dir, &profile)? else {
                if json_output {
                    print_json(&json!({ "logged_out": false, "profile": profile }))?;
                } else {
                    println!("No active session for profile '{profile}'.");
                }
                return Ok(0);
            };
            if let Some(ref explicit) = explicit_server
                && explicit != &saved.server_url
            {
                return Err(CliFailure::error(format!(
                    "profile '{profile}' is signed in to {}, not {explicit}; omit --server or use a different --profile",
                    saved.server_url
                )));
            }
            let api = ApiClient::new(&saved.server_url)?;
            let remote_err = api.logout(&saved.token).await.err();
            delete_session(&config_dir, &profile)?;
            if json_output {
                print_json(&json!({
                    "logged_out": true,
                    "profile": profile,
                    "username": saved.user.username,
                    "server_url": saved.server_url,
                    "warning": remote_err.as_ref().map(|e| e.to_string()),
                }))?;
            } else {
                if let Some(err) = remote_err {
                    eprintln!("warning: server logout failed ({err}); local session removed");
                }
                println!(
                    "Signed out @{} from {} [profile: {}]",
                    saved.user.username, saved.server_url, profile
                );
            }
            Ok(0)
        }

        Command::Whoami => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            let me = api.get_me(&saved.token).await?;
            if json_output {
                print_json(&json!({
                    "profile": profile,
                    "server_url": api.base_url(),
                    "user": me,
                }))?;
            } else {
                println!("@{} ({})", me.username, me.id);
                println!("Server:  {}", api.base_url());
                println!("Profile: {profile}");
            }
            Ok(0)
        }

        Command::Users => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            let users = api.list_users(&saved.token).await?;
            if json_output {
                print_json(&json!({ "users": users }))?;
            } else {
                println!("{}", format_users(&users, saved.user.id));
            }
            Ok(0)
        }

        Command::Chats => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            let (users, convs) = tokio::try_join!(
                api.list_users(&saved.token),
                api.list_conversations(&saved.token)
            )?;
            let users_by_id = username_map(&users, &saved.user);
            if json_output {
                print_json(&json!({ "conversations": convs }))?;
            } else {
                println!("{}", format_conversations(&convs, saved.user.id, &users_by_id));
            }
            Ok(0)
        }

        Command::Send { target, body } => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            let body = match body {
                Some(text) => text,
                None => read_message_from_stdin()?,
            };
            validate_message_body(&body)?;

            let resolved = resolve_target(&api, &saved, &target).await?;
            let client_msg_id = Uuid::new_v4().to_string();
            let msg = api
                .send_message(
                    &saved.token,
                    resolved.conversation.id,
                    &body,
                    Some(&client_msg_id),
                )
                .await?;

            if json_output {
                print_json(&msg)?;
            } else {
                let status = if msg.delivered_at.is_some() {
                    "✓✓ delivered"
                } else {
                    "✓ sent"
                };
                println!(
                    "Sent to {} (#{} · {status})",
                    resolved.peer_label, msg.seq
                );
            }
            Ok(0)
        }

        Command::History {
            target,
            limit,
            before_seq,
            after_seq,
        } => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            let resolved = resolve_target(&api, &saved, &target).await?;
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

            if json_output {
                print_json(&page)?;
            } else {
                println!(
                    "{}",
                    format_history(
                        &resolved.peer_label,
                        &page.messages,
                        page.has_more,
                        saved.user.id,
                        &users_by_id,
                    )
                );
            }
            Ok(0)
        }

        Command::Chat { target, history } => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            run_interactive_chat(&api, &saved, &target, history, json_output).await?;
            Ok(0)
        }

        Command::Watch => {
            let (api, saved) = require_session(&config_dir, &profile, explicit_server.as_deref())?;
            run_watch(&api, &saved, json_output).await?;
            Ok(0)
        }

        Command::AdminValidation { admin_token } => {
            let token = resolve_admin_token(admin_token)?;
            let server_url = explicit_server
                .or_else(|| {
                    load_session(&config_dir, &profile)
                        .ok()
                        .flatten()
                        .map(|s| s.server_url)
                })
                .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = ApiClient::new(&server_url)?;
            let stats = api.storage_validation(&token).await?;
            if json_output {
                print_json(&stats)?;
            } else {
                println!("{}", format_validation_stats(&stats));
            }
            Ok(0)
        }

        Command::AdminAudit { admin_token } => {
            let token = resolve_admin_token(admin_token)?;
            let server_url = explicit_server
                .or_else(|| {
                    load_session(&config_dir, &profile)
                        .ok()
                        .flatten()
                        .map(|s| s.server_url)
                })
                .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = ApiClient::new(&server_url)?;
            let report = api.storage_audit(&token).await?;
            if json_output {
                print_json(&report)?;
            } else {
                println!("{}", format_audit_report(&report));
            }
            if report.in_sync {
                Ok(0)
            } else {
                Err(CliFailure::code(2, String::new()))
            }
        }

        Command::Help(_) | Command::Version => unreachable!(),
    }
}

struct ResolvedTarget {
    conversation: Conversation,
    peer_label: String,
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
            let users = api.list_users(&saved.token).await.unwrap_or_default();
            let users_by_id = username_map(&users, &saved.user);
            let peer_label = existing
                .other_direct_member(saved.user.id)
                .and_then(|id| users_by_id.get(&id).map(|name| format!("@{name}")))
                .unwrap_or_else(|| existing.id.to_string());
            return Ok(ResolvedTarget {
                conversation: existing,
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

async fn run_interactive_chat(
    api: &ApiClient,
    saved: &SavedSession,
    target: &str,
    history_limit: usize,
    json_output: bool,
) -> Result<(), CliFailure> {
    let resolved = resolve_target(api, saved, target).await?;
    let conv_id = resolved.conversation.id;
    let users = api.list_users(&saved.token).await?;
    let mut users_by_id = username_map(&users, &saved.user);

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
        }
        if json_output {
            for msg in &page.messages {
                print_json_line(&json!({ "type": "history", "message": msg }))?;
            }
        } else if !page.messages.is_empty() {
            println!(
                "{}",
                format_history(
                    &resolved.peer_label,
                    &page.messages,
                    page.has_more,
                    saved.user.id,
                    &users_by_id,
                )
            );
        }
    }

    let ws_stream = api.connect_ws(&saved.token).await?;
    let (mut ws_sink, mut ws_read) = ws_stream.split();

    if !json_output {
        println!(
            "Connected to {} as @{} — chatting with {}. Type a message or /help, /quit.",
            api.base_url(),
            saved.user.username,
            resolved.peer_label
        );
        let _ = io::stdout().flush();
    }

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut pending_acks: HashMap<String, String> = HashMap::new();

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
                                handle_chat_frame(
                                    &frame,
                                    conv_id,
                                    saved,
                                    &mut users_by_id,
                                    &mut pending_acks,
                                    &mut oldest_seq,
                                    &mut newest_seq,
                                    json_output,
                                )?;
                            }
                            Err(err) => {
                                eprintln!("warning: ignored malformed frame: {err}");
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
            line_res = stdin_lines.next_line() => {
                match line_res {
                    Ok(Some(raw_line)) => {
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
                                &resolved.peer_label,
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
                            eprintln!("error: {}", err.message);
                            continue;
                        }
                        let client_msg_id = Uuid::new_v4().to_string();
                        let frame = ClientWsMessage::SendMessage {
                            client_msg_id: Some(client_msg_id.clone()),
                            recipient_id: None,
                            conversation_id: Some(conv_id),
                            body: line.to_string(),
                            content_type: None,
                        };
                        let encoded = serde_json::to_string(&frame)
                            .map_err(|err| CliFailure::error(err.to_string()))?;
                        ws_sink
                            .send(WsMessage::Text(encoded.into()))
                            .await
                            .map_err(|err| CliFailure::error(format!("failed to send frame: {err}")))?;
                        pending_acks.insert(client_msg_id, line.to_string());
                    }
                    Ok(None) => break,
                    Err(err) => {
                        return Err(CliFailure::error(format!("stdin read error: {err}")));
                    }
                }
            }
        }
    }

    // Drain any in-flight message acknowledgments briefly before closing the socket.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !pending_acks.is_empty() {
        let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, ws_read.next()).await {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                if let Ok(frame) = serde_json::from_str::<ServerWsMessage>(&text) {
                    handle_chat_frame(
                        &frame,
                        conv_id,
                        saved,
                        &mut users_by_id,
                        &mut pending_acks,
                        &mut oldest_seq,
                        &mut newest_seq,
                        json_output,
                    )?;
                }
            }
            _ => break,
        }
    }

    let _ = ws_sink.send(WsMessage::Close(None)).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_chat_frame(
    frame: &ServerWsMessage,
    conv_id: Uuid,
    saved: &SavedSession,
    users_by_id: &mut HashMap<Uuid, String>,
    pending_acks: &mut HashMap<String, String>,
    oldest_seq: &mut Option<i64>,
    newest_seq: &mut i64,
    json_output: bool,
) -> Result<(), CliFailure> {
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
                    println!("{}", format_message_line(message, saved.user.id, users_by_id));
                    let _ = io::stdout().flush();
                }
            }
        }
        ServerWsMessage::Message { message } => {
            if message.conversation_id == conv_id {
                update_seq_bounds(oldest_seq, newest_seq, message.seq);
                if !json_output {
                    println!("{}", format_message_line(message, saved.user.id, users_by_id));
                    let _ = io::stdout().flush();
                }
            } else if !json_output {
                let sender = users_by_id
                    .get(&message.sender_id)
                    .map(|n| format!("@{n}"))
                    .unwrap_or_else(|| message.sender_id.to_string()[..8].to_string());
                println!(
                    "[other chat {sender} #{}]: {}",
                    message.seq, message.body
                );
                let _ = io::stdout().flush();
            }
        }
        ServerWsMessage::Delivered {
            message_id,
            conversation_id,
            delivered_at,
        } => {
            if *conversation_id == conv_id && !json_output {
                println!(
                    "  ✓✓ delivered ({}) at {}",
                    &message_id.to_string()[..8],
                    format_local_time(*delivered_at)
                );
                let _ = io::stdout().flush();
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
                eprintln!("server error ({code}): {message}");
            }
        }
    }
    Ok(())
}

enum SlashOutcome {
    Continue,
    Quit,
}

#[allow(clippy::too_many_arguments)]
async fn handle_slash_command<S>(
    cmd_line: &str,
    api: &ApiClient,
    saved: &SavedSession,
    conv_id: Uuid,
    peer_label: &str,
    users_by_id: &HashMap<Uuid, String>,
    oldest_seq: &mut Option<i64>,
    newest_seq: &mut i64,
    ws_sink: &mut S,
    json_output: bool,
) -> Result<SlashOutcome, CliFailure>
where
    S: futures_util::Sink<WsMessage> + Unpin,
    S::Error: std::fmt::Display,
{
    let mut parts = cmd_line.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "/quit" | "/exit" | "/q" => Ok(SlashOutcome::Quit),
        "/help" => {
            if !json_output {
                println!("Commands: /history [N], /sync, /ping, /quit");
                let _ = io::stdout().flush();
            }
            Ok(SlashOutcome::Continue)
        }
        "/ping" => {
            let encoded = serde_json::to_string(&ClientWsMessage::Ping)
                .map_err(|err| CliFailure::error(err.to_string()))?;
            ws_sink
                .send(WsMessage::Text(encoded.into()))
                .await
                .map_err(|err| CliFailure::error(format!("failed to send ping: {err}")))?;
            Ok(SlashOutcome::Continue)
        }
        "/history" => {
            let limit = parts
                .next()
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(20);
            let before = oldest_seq.unwrap_or(i64::MAX);
            let page = api
                .list_messages(&saved.token, conv_id, Some(limit), Some(before), None)
                .await?;
            if let Some(first) = page.messages.first() {
                *oldest_seq = Some(oldest_seq.map_or(first.seq, |cur| cur.min(first.seq)));
            }
            if let Some(last) = page.messages.last() {
                *newest_seq = (*newest_seq).max(last.seq);
            }
            if json_output {
                print_json_line(&json!({ "type": "history", "messages": page.messages, "has_more": page.has_more }))?;
            } else if page.messages.is_empty() {
                println!("(no older messages)");
            } else {
                println!(
                    "{}",
                    format_history(
                        peer_label,
                        &page.messages,
                        page.has_more,
                        saved.user.id,
                        users_by_id,
                    )
                );
            }
            let _ = io::stdout().flush();
            Ok(SlashOutcome::Continue)
        }
        "/sync" => {
            let page = api
                .list_messages(
                    &saved.token,
                    conv_id,
                    Some(DEFAULT_HISTORY_LIMIT),
                    None,
                    Some(*newest_seq),
                )
                .await?;
            for msg in &page.messages {
                update_seq_bounds(oldest_seq, newest_seq, msg.seq);
                if json_output {
                    print_json_line(&json!({ "type": "sync", "message": msg }))?;
                } else {
                    println!("{}", format_message_line(msg, saved.user.id, users_by_id));
                }
            }
            if page.messages.is_empty() && !json_output {
                println!("(up to date)");
            }
            let _ = io::stdout().flush();
            Ok(SlashOutcome::Continue)
        }
        other => {
            if !json_output {
                eprintln!("unknown command '{other}' — try /help or /quit");
            }
            Ok(SlashOutcome::Continue)
        }
    }
}

async fn run_watch(
    api: &ApiClient,
    saved: &SavedSession,
    json_output: bool,
) -> Result<(), CliFailure> {
    let users = api.list_users(&saved.token).await.unwrap_or_default();
    let users_by_id = username_map(&users, &saved.user);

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
                                    match &frame {
                                        ServerWsMessage::Connected { user } => {
                                            println!("connected as @{} ({})", user.username, user.id);
                                        }
                                        ServerWsMessage::Message { message } => {
                                            println!(
                                                "[conv {}] {}",
                                                &message.conversation_id.to_string()[..8],
                                                format_message_line(message, saved.user.id, &users_by_id)
                                            );
                                        }
                                        ServerWsMessage::MessageAck { message, .. } => {
                                            println!(
                                                "[ack {}] {}",
                                                &message.conversation_id.to_string()[..8],
                                                format_message_line(message, saved.user.id, &users_by_id)
                                            );
                                        }
                                        ServerWsMessage::Delivered { message_id, conversation_id, delivered_at } => {
                                            println!(
                                                "[delivered {}] {} at {}",
                                                &conversation_id.to_string()[..8],
                                                &message_id.to_string()[..8],
                                                format_local_time(*delivered_at)
                                            );
                                        }
                                        ServerWsMessage::Pong => println!("pong"),
                                        ServerWsMessage::Error { code, message, .. } => {
                                            eprintln!("server error ({code}): {message}");
                                        }
                                    }
                                    let _ = io::stdout().flush();
                                }
                            }
                            Err(err) => {
                                eprintln!("warning: ignored malformed frame: {err}");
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

fn update_seq_bounds(oldest: &mut Option<i64>, newest: &mut i64, seq: i64) {
    if seq <= 0 {
        return;
    }
    *oldest = Some(oldest.map_or(seq, |cur| cur.min(seq)));
    *newest = (*newest).max(seq);
}

fn resolve_config_dir(global: &GlobalOptions) -> Result<PathBuf, CliFailure> {
    if let Some(ref dir) = global.config_dir {
        return Ok(dir.clone());
    }
    default_config_dir().map_err(CliFailure::error)
}

fn resolve_profile(global: &GlobalOptions) -> Result<String, CliFailure> {
    let raw = global
        .profile
        .clone()
        .or_else(|| {
            std::env::var("MESSENGER_PROFILE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_PROFILE.to_string());
    validate_profile(&raw).map_err(CliFailure::error)
}

fn resolve_explicit_server(global: &GlobalOptions) -> Result<Option<String>, CliFailure> {
    let raw = global.server.clone().or_else(|| {
        std::env::var("MESSENGER_SERVER_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    match raw {
        Some(url) => Ok(Some(normalize_server_url(&url)?)),
        None => Ok(None),
    }
}

fn resolve_admin_token(explicit: Option<String>) -> Result<String, CliFailure> {
    let token = explicit
        .or_else(|| std::env::var("ADMIN_TOKEN").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliFailure::error(
                "missing admin token: pass --admin-token <TOKEN> or set ADMIN_TOKEN",
            )
        })?;
    Ok(token)
}

fn require_session(
    config_dir: &std::path::Path,
    profile: &str,
    explicit_server: Option<&str>,
) -> Result<(ApiClient, SavedSession), CliFailure> {
    let saved = load_session(config_dir, profile)?.ok_or_else(|| {
        CliFailure::error(format!(
            "not signed in (profile '{profile}'). Run `messenger register <username>` or `messenger login <username>`."
        ))
    })?;
    if let Some(expected) = explicit_server
        && expected != saved.server_url
    {
        return Err(CliFailure::error(format!(
            "profile '{profile}' belongs to {}, refusing to send its token to {expected} (use a separate --profile or sign in again)",
            saved.server_url
        )));
    }
    let api = ApiClient::new(&saved.server_url)?;
    Ok((api, saved))
}

fn username_map(users: &[crate::models::User], me: &crate::models::User) -> HashMap<Uuid, String> {
    let mut map: HashMap<Uuid, String> = users
        .iter()
        .map(|u| (u.id, u.username.clone()))
        .collect();
    map.insert(me.id, me.username.clone());
    map
}

fn validate_message_body(body: &str) -> Result<(), CliFailure> {
    if body.trim().is_empty() {
        return Err(CliFailure::error("message body cannot be empty"));
    }
    if body.contains('\0') {
        return Err(CliFailure::error(
            "message body must not contain NUL bytes",
        ));
    }
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(CliFailure::error(format!(
            "message body exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn read_message_from_stdin() -> Result<String, CliFailure> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|err| CliFailure::error(format!("failed to read message from stdin: {err}")))?;
    // Trim a single trailing newline produced by `echo` / heredocs.
    let trimmed = buf
        .strip_suffix("\r\n")
        .or_else(|| buf.strip_suffix('\n'))
        .unwrap_or(&buf);
    Ok(trimmed.to_string())
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), CliFailure> {
    let pretty = serde_json::to_string_pretty(val)
        .map_err(|err| CliFailure::error(format!("JSON serialization error: {err}")))?;
    println!("{pretty}");
    let _ = io::stdout().flush();
    Ok(())
}

fn print_json_line<T: serde::Serialize>(val: &T) -> Result<(), CliFailure> {
    let compact = serde_json::to_string(val)
        .map_err(|err| CliFailure::error(format!("JSON serialization error: {err}")))?;
    println!("{compact}");
    let _ = io::stdout().flush();
    Ok(())
}
