use std::io::{self, IsTerminal, Read, Write};

use serde_json::json;

use crate::cli::args::{DEFAULT_SERVER_URL, InviteCodeSource, PasswordSource};
use crate::cli::client::ApiClient;
use crate::cli::format::sanitize_terminal_text;
use crate::cli::session::{SavedSession, delete_session, load_session, save_session};
use crate::crypto;
use crate::models::normalize_username;

use super::{CliContext, CliFailure, MAX_ADMIN_TOKEN_BYTES, print_json};

pub(super) async fn run_register(
    ctx: &CliContext,
    username: String,
    password_source: PasswordSource,
    invite_code_source: InviteCodeSource,
) -> Result<u8, CliFailure> {
    let normalized = normalize_username(&username).map_err(CliFailure::error)?;
    let server_url = ctx
        .explicit_server
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
    let password = resolve_password(password_source, true).await?;
    crypto::validate_password(&password).map_err(CliFailure::error)?;
    let invite_code = resolve_invite_code(&api, invite_code_source).await?;
    let auth = api
        .register_with_invite_code(
            &normalized,
            &password,
            invite_code.as_deref().map(String::as_str),
        )
        .await?;
    drop(invite_code);
    drop(password);
    let saved = SavedSession {
        server_url: api.base_url().to_string(),
        token: auth.token.clone(),
        user: auth.user.clone(),
    };
    let path = save_session(&ctx.config_dir, &ctx.profile, &saved)?;
    if ctx.json_output {
        print_json(&json!({
            "profile": ctx.profile,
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
            sanitize_terminal_text(&ctx.profile, false)
        );
    }
    Ok(0)
}

pub(super) async fn run_login(
    ctx: &CliContext,
    username: String,
    password_source: PasswordSource,
) -> Result<u8, CliFailure> {
    let normalized = normalize_username(&username).map_err(CliFailure::error)?;
    let server_url = ctx
        .explicit_server
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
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
    let path = save_session(&ctx.config_dir, &ctx.profile, &saved)?;
    if ctx.json_output {
        print_json(&json!({
            "profile": ctx.profile,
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
            sanitize_terminal_text(&ctx.profile, false)
        );
    }
    Ok(0)
}

pub(super) async fn run_logout(ctx: &CliContext) -> Result<u8, CliFailure> {
    let Some(saved) = load_session(&ctx.config_dir, &ctx.profile)? else {
        if ctx.json_output {
            print_json(&json!({ "logged_out": false, "profile": ctx.profile }))?;
        } else {
            println!(
                "No active session for profile '{}'.",
                sanitize_terminal_text(&ctx.profile, false)
            );
        }
        return Ok(0);
    };
    if let Some(ref explicit) = ctx.explicit_server
        && explicit != &saved.server_url
    {
        return Err(CliFailure::error(format!(
            "profile '{}' is signed in to {}, not {explicit}; omit --server or use a different --profile",
            ctx.profile, saved.server_url
        )));
    }
    let api = ctx.build_client(&saved.server_url)?;
    let remote_err = api.logout(&saved.token).await.err();
    delete_session(&ctx.config_dir, &ctx.profile)?;
    if ctx.json_output {
        print_json(&json!({
            "logged_out": true,
            "profile": ctx.profile,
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
            sanitize_terminal_text(&ctx.profile, false)
        );
    }
    Ok(0)
}

pub(super) async fn run_whoami(ctx: &CliContext) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let me = api.get_me(&saved.token).await?;
    if ctx.json_output {
        print_json(&json!({
            "profile": ctx.profile,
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
        println!("Profile: {}", sanitize_terminal_text(&ctx.profile, false));
    }
    Ok(0)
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

async fn resolve_invite_code(
    api: &ApiClient,
    source: InviteCodeSource,
) -> Result<Option<zeroize::Zeroizing<String>>, CliFailure> {
    match source {
        InviteCodeSource::File(path) => {
            let meta = std::fs::symlink_metadata(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to inspect invite code file '{}': {err}",
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliFailure::error(format!(
                    "invite code path '{}' must be a regular file (not a symlink)",
                    path.display()
                )));
            }
            let file = std::fs::File::open(&path).map_err(|err| {
                CliFailure::error(format!(
                    "failed to open invite code file '{}': {err}",
                    path.display()
                ))
            })?;
            let raw = read_bounded_secret(file, &path.display().to_string(), "invite code")?;
            let trimmed = zeroize::Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err(CliFailure::error(format!(
                    "invite code file '{}' is empty",
                    path.display()
                )));
            }
            Ok(Some(trimmed))
        }
        InviteCodeSource::EnvOrPrompt => {
            if let Ok(env_code) = std::env::var("MESSENGER_INVITE_CODE") {
                let env_code = zeroize::Zeroizing::new(env_code);
                let trimmed = zeroize::Zeroizing::new(env_code.trim().to_string());
                if !trimmed.is_empty() {
                    return Ok(Some(trimmed));
                }
            }
            if let Ok((_, health)) = api.health().await
                && health.registration_mode == "invite_only"
            {
                if !io::stdin().is_terminal() {
                    return Err(CliFailure::error(
                        "server requires an invite code for registration: set MESSENGER_INVITE_CODE, pass --invite-code-file <PATH>, or run interactively in a terminal",
                    ));
                }
                let raw = prompt_hidden_secret(
                    "Invite code: ",
                    "invite code",
                    "set MESSENGER_INVITE_CODE or pass --invite-code-file <PATH>",
                )
                .await?;
                let trimmed = zeroize::Zeroizing::new(raw.trim().to_string());
                if trimmed.is_empty() {
                    return Err(CliFailure::error("invite code cannot be empty"));
                }
                return Ok(Some(trimmed));
            }
            Ok(None)
        }
    }
}

fn strip_trailing_newline(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

async fn prompt_hidden_password(prompt: &str) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    prompt_hidden_secret(
        prompt,
        "password",
        "set MESSENGER_PASSWORD or pass --password-stdin / --password-file <PATH>",
    )
    .await
}

#[cfg(unix)]
async fn prompt_hidden_secret(
    prompt: &str,
    secret_name: &str,
    fallback_hint: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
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
        return Err(CliFailure::error(format!(
            "refusing to prompt for {secret_name} because terminal echo could not be disabled; {fallback_hint}"
        )));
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
        .name("cli-secret-prompt".into())
        .spawn(move || {
            let mut line = zeroize::Zeroizing::new(String::new());
            let res = io::stdin().read_line(&mut line).map(|_| line);
            let _ = tx.send(res);
        })
        .map_err(|err| {
            guard.restore();
            CliFailure::error(format!("failed to start {secret_name} prompt reader: {err}"))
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
                    return Err(CliFailure::error(format!("failed to read {secret_name}: {err}")));
                }
                Err(_) => {
                    return Err(CliFailure::error(format!(
                        "{secret_name} prompt reader terminated unexpectedly"
                    )));
                }
            }
        }
    };

    Ok(zeroize::Zeroizing::new(
        strip_trailing_newline(&line).to_string(),
    ))
}

#[cfg(not(unix))]
async fn prompt_hidden_secret(
    _prompt: &str,
    secret_name: &str,
    fallback_hint: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    Err(CliFailure::error(format!(
        "refusing to prompt for {secret_name} because terminal echo suppression is not supported on this platform; {fallback_hint}"
    )))
}

pub(super) fn read_bounded_secret<R: io::Read>(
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
