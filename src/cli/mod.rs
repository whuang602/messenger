pub mod args;
pub mod client;
pub mod format;
pub mod session;

use std::collections::{HashMap, HashSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::cli::args::{
    AdminTokenSource, Command, DEFAULT_PROFILE, DEFAULT_SERVER_URL, GlobalOptions, PasswordSource,
    help_text, parse_args,
};
use crate::cli::client::{
    ApiClient, ClientError, is_cleartext_non_loopback, normalize_server_url,
};
use crate::cli::format::{
    format_audit_report, format_conversations, format_health, format_history, format_local_time,
    format_message_line, format_users, format_validation_stats, sanitize_terminal_text,
};
use crate::cli::session::{
    SavedSession, default_config_dir, delete_session, load_session, save_session, validate_profile,
};
use crate::crypto;
use crate::models::{
    ClientWsMessage, Conversation, ServerWsMessage, has_visible_message_content, normalize_username,
};

const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_ADMIN_TOKEN_BYTES: usize = 4096;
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
                eprintln!(
                    "error: {}",
                    sanitize_terminal_text(&failure.message, false)
                );
            }
            ExitCode::from(failure.exit_code)
        }
    }
}

fn build_client(server_url: &str, ca_cert: Option<&Path>) -> Result<ApiClient, CliFailure> {
    let api = ApiClient::with_ca_cert(server_url, ca_cert)?;
    if is_cleartext_non_loopback(api.base_url()) {
        eprintln!(
            "warning: connecting over unencrypted http:// to non-loopback host '{}'; credentials and messages are sent in cleartext (use https:// outside trusted local networks)",
            sanitize_terminal_text(api.base_url(), false)
        );
    }
    Ok(api)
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
    let ca_cert = resolve_ca_cert(&parsed.global);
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
            let api = build_client(&server_url, ca_cert.as_deref())?;
            let (status, health) = api.health().await?;
            if json_output {
                print_json(&health)?;
            } else {
                println!("{}", format_health(api.base_url(), &health));
            }
            Ok(if status.is_success() { 0 } else { 1 })
        }

        Command::Register {
            username,
            password_source,
        } => {
            let normalized = normalize_username(&username).map_err(CliFailure::error)?;
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = build_client(&server_url, ca_cert.as_deref())?;
            let password = resolve_password(password_source, true).await?;
            crypto::validate_password(&password).map_err(CliFailure::error)?;
            let auth = api.register(&normalized, &password).await?;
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
                    sanitize_terminal_text(&saved.user.username, false),
                    saved.user.id,
                    sanitize_terminal_text(&saved.server_url, false),
                    sanitize_terminal_text(&profile, false)
                );
            }
            Ok(0)
        }

        Command::Login {
            username,
            password_source,
        } => {
            let normalized = normalize_username(&username).map_err(CliFailure::error)?;
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = build_client(&server_url, ca_cert.as_deref())?;
            let password = resolve_password(password_source, false).await?;
            if password.is_empty() {
                return Err(CliFailure::error("password cannot be empty"));
            }
            let auth = api.login(&normalized, &password).await?;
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
                    sanitize_terminal_text(&saved.user.username, false),
                    saved.user.id,
                    sanitize_terminal_text(&saved.server_url, false),
                    sanitize_terminal_text(&profile, false)
                );
            }
            Ok(0)
        }

        Command::Logout => {
            let Some(saved) = load_session(&config_dir, &profile)? else {
                if json_output {
                    print_json(&json!({ "logged_out": false, "profile": profile }))?;
                } else {
                    println!(
                        "No active session for profile '{}'.",
                        sanitize_terminal_text(&profile, false)
                    );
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
            let api = build_client(&saved.server_url, ca_cert.as_deref())?;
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
                    eprintln!(
                        "warning: server logout failed ({}); local session removed",
                        sanitize_terminal_text(&err.to_string(), false)
                    );
                }
                println!(
                    "Signed out @{} from {} [profile: {}]",
                    sanitize_terminal_text(&saved.user.username, false),
                    sanitize_terminal_text(&saved.server_url, false),
                    sanitize_terminal_text(&profile, false)
                );
            }
            Ok(0)
        }

        Command::Whoami => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            let me = api.get_me(&saved.token).await?;
            if json_output {
                print_json(&json!({
                    "profile": profile,
                    "server_url": api.base_url(),
                    "user": me,
                }))?;
            } else {
                println!(
                    "@{} ({})",
                    sanitize_terminal_text(&me.username, false),
                    me.id
                );
                println!("Server:  {}", sanitize_terminal_text(api.base_url(), false));
                println!("Profile: {}", sanitize_terminal_text(&profile, false));
            }
            Ok(0)
        }

        Command::Users => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            let users = api.list_users(&saved.token).await?;
            if json_output {
                print_json(&json!({ "users": users }))?;
            } else {
                println!("{}", format_users(&users, saved.user.id));
            }
            Ok(0)
        }

        Command::Chats => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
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

        Command::Send {
            target,
            body,
            image,
            read_stdin,
        } => {
            use crate::models::{MAX_IMAGE_BYTES, detect_image_content_type, sha256_hex};

            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;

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

            let resolved = resolve_target(&api, &saved, &target).await?;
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

            if json_output {
                print_json(&msg)?;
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

        Command::Download {
            attachment_id,
            output,
        } => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            let att_uuid = Uuid::parse_str(attachment_id.trim())
                .map_err(|_| CliFailure::error(format!("invalid attachment UUID '{attachment_id}'")))?;
            let downloaded = api.download_attachment(&saved.token, att_uuid).await?;
            std::fs::write(&output, &downloaded.data).map_err(|err| {
                CliFailure::error(format!("failed to write '{}': {err}", output.display()))
            })?;

            if json_output {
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

        Command::History {
            target,
            limit,
            before_seq,
            after_seq,
        } => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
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

            if let Some(last) = page.messages.last()
                && last.seq > 0
            {
                let _ = api
                    .mark_read(&saved.token, resolved.conversation.id, last.seq)
                    .await;
            }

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

        Command::Read { target, seq } => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            let resolved = resolve_target(&api, &saved, &target).await?;
            let target_seq = seq.unwrap_or(resolved.conversation.last_seq);
            let cursor = api
                .mark_read(&saved.token, resolved.conversation.id, target_seq)
                .await?;
            if json_output {
                print_json(&cursor)?;
            } else {
                println!(
                    "Marked {} read through #{}",
                    sanitize_terminal_text(&resolved.peer_label, false),
                    cursor.last_read_seq
                );
            }
            Ok(0)
        }

        Command::Chat { target, history } => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            run_interactive_chat(&api, &saved, &target, history, json_output).await?;
            Ok(0)
        }

        Command::Watch => {
            let (api, saved) = require_session(
                &config_dir,
                &profile,
                explicit_server.as_deref(),
                ca_cert.as_deref(),
            )?;
            run_watch(&api, &saved, json_output).await?;
            Ok(0)
        }

        Command::AdminValidation { token_source } => {
            let token = resolve_admin_token(token_source)?;
            // Never implicitly reuse a user profile's server_url for ADMIN_TOKEN.
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = build_client(&server_url, ca_cert.as_deref())?;
            let stats = api.storage_validation(&token).await?;
            if json_output {
                print_json(&stats)?;
            } else {
                println!("{}", format_validation_stats(&stats));
            }
            Ok(0)
        }

        Command::AdminAudit { token_source } => {
            let token = resolve_admin_token(token_source)?;
            // Never implicitly reuse a user profile's server_url for ADMIN_TOKEN.
            let server_url = explicit_server.unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
            let api = build_client(&server_url, ca_cert.as_deref())?;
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
            sanitize_terminal_text(api.base_url(), false),
            sanitize_terminal_text(&saved.user.username, false),
            sanitize_terminal_text(&resolved.peer_label, false)
        );
        let _ = io::stdout().flush();
    }

    let mut stdin_reader = BoundedLineReader::new(
        BufReader::new(tokio::io::stdin()),
        MAX_MESSAGE_BYTES + 2,
    );
    let mut pending_acks: HashSet<String> = HashSet::new();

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
                                let mark_read_seq = handle_chat_frame(
                                    &frame,
                                    conv_id,
                                    saved,
                                    &mut users_by_id,
                                    &mut pending_acks,
                                    &mut oldest_seq,
                                    &mut newest_seq,
                                    json_output,
                                )?;
                                if let Some(seq) = mark_read_seq {
                                    let mark = ClientWsMessage::MarkRead {
                                        conversation_id: conv_id,
                                        seq,
                                    };
                                    if let Ok(encoded) = serde_json::to_string(&mark) {
                                        let _ = ws_sink.send(WsMessage::Text(encoded.into())).await;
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
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !pending_acks.is_empty() {
        let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, ws_read.next()).await {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                if let Ok(frame) = serde_json::from_str::<ServerWsMessage>(&text) {
                    let _ = handle_chat_frame(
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

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Line(String),
    TooLong,
    Eof,
}

/// Cancellation-safe bounded `\n`-delimited line reader for use inside `tokio::select!`.
///
/// Accumulates partial chunks and overflow state on `self` across polls so that
/// cancelling `next_line()` when another `select!` branch fires never loses
/// buffered bytes or resets overflow tracking for an oversized line.
struct BoundedLineReader<R> {
    reader: R,
    max_bytes: usize,
    buf: Vec<u8>,
    overflow: bool,
}

impl<R: AsyncBufRead + Unpin> BoundedLineReader<R> {
    fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader,
            max_bytes,
            buf: Vec::new(),
            overflow: false,
        }
    }

    async fn next_line(&mut self) -> io::Result<BoundedLine> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if self.overflow {
                    self.overflow = false;
                    self.buf.clear();
                    return Ok(BoundedLine::TooLong);
                }
                if self.buf.is_empty() {
                    return Ok(BoundedLine::Eof);
                }
                let bytes = std::mem::take(&mut self.buf);
                let text = String::from_utf8(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(BoundedLine::Line(text));
            }

            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                if !self.overflow {
                    if self.buf.len().saturating_add(nl_pos) > self.max_bytes {
                        self.overflow = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(&available[..nl_pos]);
                    }
                }
                self.reader.consume(nl_pos + 1);
                if self.overflow {
                    self.overflow = false;
                    self.buf.clear();
                    return Ok(BoundedLine::TooLong);
                }
                let bytes = std::mem::take(&mut self.buf);
                let text = String::from_utf8(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(BoundedLine::Line(text));
            } else {
                let chunk_len = available.len();
                if !self.overflow {
                    if self.buf.len().saturating_add(chunk_len) > self.max_bytes {
                        self.overflow = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(available);
                    }
                }
                self.reader.consume(chunk_len);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_chat_frame(
    frame: &ServerWsMessage,
    conv_id: Uuid,
    saved: &SavedSession,
    users_by_id: &mut HashMap<Uuid, String>,
    pending_acks: &mut HashSet<String>,
    oldest_seq: &mut Option<i64>,
    newest_seq: &mut i64,
    json_output: bool,
) -> Result<Option<i64>, CliFailure> {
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
                if message.sender_id != saved.user.id && message.seq > 0 {
                    return Ok(Some(message.seq));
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
                println!("[other chat {sender} #{}]: {rendered}", message.seq);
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
        ServerWsMessage::ReadUpdated { .. } => {}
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
    Ok(None)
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
            if let Some(last) = page.messages.last()
                && last.seq > 0
            {
                let _ = api.mark_read(&saved.token, conv_id, last.seq).await;
            }
            if page.messages.is_empty() && !json_output {
                println!("(up to date)");
            }
            let _ = io::stdout().flush();
            Ok(SlashOutcome::Continue)
        }
        other => {
            if !json_output {
                eprintln!(
                    "unknown command '{}' — try /help or /quit",
                    sanitize_terminal_text(other, false)
                );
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
                                            println!(
                                                "connected as @{} ({})",
                                                sanitize_terminal_text(&user.username, false),
                                                user.id
                                            );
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
                                        ServerWsMessage::ReadUpdated { conversation_id, last_read_seq, .. } => {
                                            println!(
                                                "[read {}] last_read_seq=#{last_read_seq}",
                                                &conversation_id.to_string()[..8]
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

fn resolve_ca_cert(global: &GlobalOptions) -> Option<PathBuf> {
    global.ca_cert.clone().or_else(|| {
        std::env::var("MESSENGER_CA_CERT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    })
}

async fn resolve_password(
    source: PasswordSource,
    confirm: bool,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    match source {
        PasswordSource::Stdin => {
            let raw = read_bounded_secret(io::stdin(), "stdin", "password")?;
            Ok(zeroize::Zeroizing::new(
                strip_trailing_newline(&raw).to_string(),
            ))
        }
        PasswordSource::File(path) => {
            let meta = std::fs::symlink_metadata(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to inspect password file '{}': {err}",
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliFailure::error(format!(
                    "password path '{}' must be a regular file (not a symlink)",
                    path.display()
                )));
            }
            let file = std::fs::File::open(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to open password file '{}': {err}",
                    path.display()
                ))
            })?;
            let raw = read_bounded_secret(file, &path.display().to_string(), "password")?;
            Ok(zeroize::Zeroizing::new(
                strip_trailing_newline(&raw).to_string(),
            ))
        }
        PasswordSource::EnvOrPrompt => {
            if let Ok(env_pw) = std::env::var("MESSENGER_PASSWORD")
                && !env_pw.is_empty()
            {
                return Ok(zeroize::Zeroizing::new(env_pw));
            }
            if !io::stdin().is_terminal() {
                return Err(CliFailure::error(
                    "missing password: set MESSENGER_PASSWORD, pass --password-stdin / --password-file <PATH>, or run interactively in a terminal",
                ));
            }
            let first = prompt_hidden_password("Password: ").await?;
            if confirm {
                let second = prompt_hidden_password("Confirm password: ").await?;
                if *first != *second {
                    return Err(CliFailure::error("passwords do not match"));
                }
            }
            Ok(first)
        }
    }
}

fn strip_trailing_newline(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

#[cfg(unix)]
async fn prompt_hidden_password(prompt: &str) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    use std::process::Stdio;
    use tokio::signal::unix::{SignalKind, signal};

    struct EchoGuard {
        saved_state: Option<String>,
        active: bool,
    }

    impl EchoGuard {
        fn restore(&mut self) {
            if !self.active {
                return;
            }
            self.active = false;
            if let Some(ref state) = self.saved_state {
                let restored = std::process::Command::new("stty")
                    .arg(state)
                    .stdin(Stdio::inherit())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if restored {
                    return;
                }
            }
            let _ = std::process::Command::new("stty")
                .arg("echo")
                .stdin(Stdio::inherit())
                .status();
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    // Install SIGINT/SIGTERM listeners before disabling echo so Ctrl-C at any
    // point during the prompt restores the saved terminal state cleanly.
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|err| CliFailure::error(format!("failed to install SIGINT handler: {err}")))?;
    let mut sigterm = signal(SignalKind::terminate()).ok();

    let saved_state = std::process::Command::new("stty")
        .arg("-g")
        .stdin(Stdio::inherit())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let disabled = std::process::Command::new("stty")
        .arg("-echo")
        .stdin(Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !disabled {
        return Err(CliFailure::error(
            "refusing to prompt for password because terminal echo could not be disabled; use --password-stdin or --password-file <PATH>",
        ));
    }
    let mut guard = EchoGuard {
        saved_state,
        active: true,
    };

    eprint!("{prompt}");
    let _ = io::stderr().flush();

    // Run blocking stdin read on a detached OS thread rather than Tokio's
    // blocking pool so exiting on Ctrl-C never hangs waiting for runtime drain.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("cli-password-prompt".into())
        .spawn(move || {
            let mut line = zeroize::Zeroizing::new(String::new());
            let res = io::stdin().read_line(&mut line).map(|_| line);
            let _ = tx.send(res);
        })
        .map_err(|err| {
            guard.restore();
            CliFailure::error(format!("failed to start password prompt reader: {err}"))
        })?;

    let line = tokio::select! {
        biased;
        _ = sigint.recv() => {
            guard.restore();
            eprintln!();
            return Err(CliFailure::code(130, "interrupted"));
        }
        _ = async {
            match sigterm.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => {
            guard.restore();
            eprintln!();
            return Err(CliFailure::code(143, "terminated"));
        }
        res = rx => {
            guard.restore();
            eprintln!();
            match res {
                Ok(Ok(line)) => line,
                Ok(Err(err)) => {
                    return Err(CliFailure::error(format!("failed to read password: {err}")));
                }
                Err(_) => {
                    return Err(CliFailure::error("password prompt reader terminated unexpectedly"));
                }
            }
        }
    };

    Ok(zeroize::Zeroizing::new(
        strip_trailing_newline(&line).to_string(),
    ))
}

#[cfg(not(unix))]
async fn prompt_hidden_password(_prompt: &str) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    Err(CliFailure::error(
        "refusing to prompt for password because terminal echo suppression is not supported on this platform; set MESSENGER_PASSWORD or pass --password-stdin / --password-file <PATH>",
    ))
}

fn resolve_admin_token(
    source: AdminTokenSource,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    let raw = match source {
        AdminTokenSource::Env => std::env::var("ADMIN_TOKEN")
            .ok()
            .map(zeroize::Zeroizing::new)
            .ok_or_else(|| {
                CliFailure::error(
                    "missing admin token: set ADMIN_TOKEN, or pass --admin-token-stdin / --admin-token-file <PATH>",
                )
            })?,
        AdminTokenSource::Stdin => read_bounded_secret(io::stdin(), "stdin", "admin token")?,
        AdminTokenSource::File(path) => {
            let meta = std::fs::symlink_metadata(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to inspect admin token file '{}': {err}",
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliFailure::error(format!(
                    "admin token path '{}' must be a regular file (not a symlink)",
                    path.display()
                )));
            }
            let file = std::fs::File::open(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to open admin token file '{}': {err}",
                    path.display()
                ))
            })?;
            read_bounded_secret(file, &path.display().to_string(), "admin token")?
        }
    };

    let token = zeroize::Zeroizing::new(raw.trim().to_string());
    if token.is_empty() {
        return Err(CliFailure::error("admin token cannot be empty"));
    }
    Ok(token)
}

fn read_bounded_secret<R: Read>(
    reader: R,
    label: &str,
    secret_name: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(MAX_ADMIN_TOKEN_BYTES + 1));
    reader
        .take((MAX_ADMIN_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| {
            CliFailure::error(format!("failed to read {secret_name} from {label}: {err}"))
        })?;
    if buf.len() > MAX_ADMIN_TOKEN_BYTES {
        return Err(CliFailure::error(format!(
            "{secret_name} from {label} exceeds maximum size of {MAX_ADMIN_TOKEN_BYTES} bytes"
        )));
    }
    let bytes = std::mem::take(&mut *buf);
    match String::from_utf8(bytes) {
        Ok(s) => Ok(zeroize::Zeroizing::new(s)),
        Err(err) => {
            let msg = format!("{secret_name} from {label} is not valid UTF-8: {err}");
            let mut raw = err.into_bytes();
            zeroize::Zeroize::zeroize(&mut raw);
            Err(CliFailure::error(msg))
        }
    }
}

fn require_session(
    config_dir: &Path,
    profile: &str,
    explicit_server: Option<&str>,
    ca_cert: Option<&Path>,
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
    let api = build_client(&saved.server_url, ca_cert)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn bounded_line_reader_is_cancellation_safe_across_select() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut lines = BoundedLineReader::new(BufReader::with_capacity(4, reader), 10);

        // Write first half of a valid line, then simulate a select! cancellation before the newline.
        writer.write_all(b"hello ").await.unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        tx.send(()).unwrap();
        tokio::select! {
            biased;
            res = lines.next_line() => panic!("should not finish without newline: {res:?}"),
            _ = &mut rx => {}
        }

        // Write second half + newline -> full line must be preserved intact.
        writer.write_all(b"bot\n").await.unwrap();
        assert_eq!(
            lines.next_line().await.unwrap(),
            BoundedLine::Line("hello bot".into())
        );

        // Write start of an oversized line (> 10 bytes), cancel mid-line, then finish the line.
        writer.write_all(b"0123456789ABCDEF").await.unwrap();
        let (tx2, mut rx2) = tokio::sync::oneshot::channel::<()>();
        tx2.send(()).unwrap();
        tokio::select! {
            biased;
            res = lines.next_line() => panic!("should not finish oversized line without newline: {res:?}"),
            _ = &mut rx2 => {}
        }
        writer.write_all(b"tail\nok\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap(), BoundedLine::TooLong);
        assert_eq!(
            lines.next_line().await.unwrap(),
            BoundedLine::Line("ok".into())
        );

        drop(writer);
        assert_eq!(lines.next_line().await.unwrap(), BoundedLine::Eof);
    }
}
