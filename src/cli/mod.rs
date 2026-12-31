pub mod args;
pub mod client;
pub mod format;
pub mod session;

mod admin;
mod auth;
mod groups;
mod live;
mod messages;
mod secrets;

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uuid::Uuid;

use crate::cli::args::{Command, DEFAULT_PROFILE, GlobalOptions, help_text, parse_args};
use crate::cli::client::{
    ApiClient, ClientError, is_cleartext_non_loopback, normalize_server_url,
};
use crate::cli::format::sanitize_terminal_text;
use crate::cli::session::{SavedSession, default_config_dir, load_session, validate_profile};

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

struct CliContext {
    config_dir: PathBuf,
    profile: String,
    explicit_server: Option<String>,
    ca_cert: Option<PathBuf>,
    json_output: bool,
}

impl CliContext {
    fn from_global(global: &GlobalOptions) -> Result<Self, CliFailure> {
        let config_dir = resolve_config_dir(global)?;
        let profile = resolve_profile(global)?;
        let explicit_server = resolve_explicit_server(global)?;
        let ca_cert = resolve_ca_cert(global);
        Ok(Self {
            config_dir,
            profile,
            explicit_server,
            ca_cert,
            json_output: global.json,
        })
    }

    fn build_client(&self, server_url: &str) -> Result<ApiClient, CliFailure> {
        build_client(server_url, self.ca_cert.as_deref())
    }

    fn require_session(&self) -> Result<(ApiClient, SavedSession), CliFailure> {
        require_session(
            &self.config_dir,
            &self.profile,
            self.explicit_server.as_deref(),
            self.ca_cert.as_deref(),
        )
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

    let ctx = CliContext::from_global(&parsed.global)?;

    match parsed.command {
        Command::Health => admin::run_health(&ctx).await,

        Command::Register {
            username,
            password_source,
            invite_code_source,
        } => auth::run_register(&ctx, username, password_source, invite_code_source).await,

        Command::Login {
            username,
            password_source,
        } => auth::run_login(&ctx, username, password_source).await,

        Command::Logout { all, keep_current } => auth::run_logout(&ctx, all, keep_current).await,

        Command::ChangePassword {
            password_source,
            logout_all,
        } => auth::run_change_password(&ctx, password_source, logout_all).await,

        Command::Sessions(sessions_cmd) => auth::run_sessions(&ctx, sessions_cmd).await,

        Command::Whoami => auth::run_whoami(&ctx).await,

        Command::Users => admin::run_users(&ctx).await,

        Command::Chats => messages::run_chats(&ctx).await,

        Command::Group(group_cmd) => {
            let (api, saved) = ctx.require_session()?;
            groups::run_group_command(&api, &saved, group_cmd, ctx.json_output).await?;
            Ok(0)
        }

        Command::Send {
            target,
            body,
            image,
            read_stdin,
        } => messages::run_send(&ctx, target, body, image, read_stdin).await,

        Command::Download {
            attachment_id,
            output,
        } => messages::run_download(&ctx, attachment_id, output).await,

        Command::History {
            target,
            limit,
            before_seq,
            after_seq,
        } => messages::run_history(&ctx, target, limit, before_seq, after_seq).await,

        Command::Read { target, seq } => messages::run_read(&ctx, target, seq).await,

        Command::Chat { target, history } => {
            let (api, saved) = ctx.require_session()?;
            live::run_interactive_chat(&api, &saved, &target, history, ctx.json_output).await?;
            Ok(0)
        }

        Command::Watch => {
            let (api, saved) = ctx.require_session()?;
            live::run_watch(&api, &saved, ctx.json_output).await?;
            Ok(0)
        }

        Command::AdminValidation { token_source } => {
            admin::run_admin_validation(&ctx, token_source).await
        }

        Command::AdminAudit { token_source } => admin::run_admin_audit(&ctx, token_source).await,

        Command::AdminRevokeSessions {
            target,
            token_source,
        } => admin::run_admin_revoke_sessions(&ctx, target, token_source).await,

        Command::Help(_) | Command::Version => unreachable!(),
    }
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
