use std::io::{self, IsTerminal};

use serde_json::json;
use uuid::Uuid;

use crate::cli::args::{
    ChangePasswordSource, DEFAULT_SERVER_URL, InviteCodeSource, PasswordSource, SessionsCommand,
};
use crate::cli::client::ApiClient;
use crate::cli::format::{format_sessions, sanitize_terminal_text};
use crate::cli::session::{SavedSession, delete_session, load_session, save_session};
use crate::crypto;
use crate::models::normalize_username;
use crate::routes::AuthResponse;

use super::secrets::{
    prompt_hidden_password, prompt_hidden_secret, read_bounded_secret, read_password_file,
    read_secret_file, strip_trailing_newline,
};
use super::{CliContext, CliFailure, print_json};

fn save_and_print_auth_session(
    ctx: &CliContext,
    api: &ApiClient,
    auth: AuthResponse,
    action_label: &str,
) -> Result<u8, CliFailure> {
    let saved = SavedSession {
        server_url: api.base_url().to_string(),
        token: auth.token,
        user: auth.user,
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
            "{action_label} @{} (id: {}) on {} [profile: {}]",
            sanitize_terminal_text(&saved.user.username, false),
            saved.user.id,
            sanitize_terminal_text(&saved.server_url, false),
            sanitize_terminal_text(&ctx.profile, false)
        );
    }
    Ok(0)
}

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
    save_and_print_auth_session(ctx, &api, auth, "Registered")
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
    drop(password);
    save_and_print_auth_session(ctx, &api, auth, "Signed in as")
}

pub(super) async fn run_logout(
    ctx: &CliContext,
    all: bool,
    keep_current: bool,
) -> Result<u8, CliFailure> {
    if all {
        let (api, saved) = ctx.require_session()?;
        let resp = api.logout_all(&saved.token, keep_current).await?;
        let local_session_removed = if !keep_current {
            delete_session(&ctx.config_dir, &ctx.profile)?;
            true
        } else {
            false
        };
        if ctx.json_output {
            print_json(&json!({
                "logged_out": !keep_current,
                "all": true,
                "keep_current": keep_current,
                "revoked_sessions": resp.revoked_sessions,
                "local_session_removed": local_session_removed,
                "profile": ctx.profile,
                "username": saved.user.username,
                "server_url": saved.server_url,
            }))?;
        } else if keep_current {
            println!(
                "Revoked {} other session(s) for @{} on {}; kept current session [profile: {}]",
                resp.revoked_sessions,
                sanitize_terminal_text(&saved.user.username, false),
                sanitize_terminal_text(&saved.server_url, false),
                sanitize_terminal_text(&ctx.profile, false)
            );
        } else {
            println!(
                "Signed out @{} from all sessions ({} revoked) on {} [profile: {}]",
                sanitize_terminal_text(&saved.user.username, false),
                resp.revoked_sessions,
                sanitize_terminal_text(&saved.server_url, false),
                sanitize_terminal_text(&ctx.profile, false)
            );
        }
        return Ok(0);
    }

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

pub(super) async fn run_sessions(
    ctx: &CliContext,
    cmd: SessionsCommand,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    match cmd {
        SessionsCommand::List => {
            let sessions = api.list_sessions(&saved.token).await?;
            if ctx.json_output {
                print_json(&json!({ "sessions": sessions }))?;
            } else {
                println!("{}", format_sessions(&sessions));
            }
            Ok(0)
        }
        SessionsCommand::Revoke { session_id } => {
            let parsed_id = Uuid::parse_str(session_id.trim()).map_err(|_| {
                CliFailure::error(format!(
                    "invalid session ID '{}': expected a UUID",
                    sanitize_terminal_text(&session_id, false)
                ))
            })?;
            let revoked_current = api.revoke_session(&saved.token, parsed_id).await?;
            if revoked_current {
                delete_session(&ctx.config_dir, &ctx.profile)?;
            }
            if ctx.json_output {
                print_json(&json!({
                    "revoked": true,
                    "session_id": parsed_id,
                    "revoked_current": revoked_current,
                    "local_session_removed": revoked_current,
                    "profile": ctx.profile,
                }))?;
            } else if revoked_current {
                println!(
                    "Revoked current session {parsed_id} and removed local profile '{}'.",
                    sanitize_terminal_text(&ctx.profile, false)
                );
            } else {
                println!("Revoked session {parsed_id}.");
            }
            Ok(0)
        }
    }
}

pub(super) async fn run_change_password(
    ctx: &CliContext,
    password_source: ChangePasswordSource,
    logout_all: bool,
) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let (current_password, new_password) = resolve_change_passwords(password_source).await?;
    if current_password.is_empty() {
        return Err(CliFailure::error("current password cannot be empty"));
    }
    if current_password.len() > crypto::MAX_PASSWORD_LEN {
        return Err(CliFailure::error(format!(
            "current password must be at most {} bytes",
            crypto::MAX_PASSWORD_LEN
        )));
    }
    crypto::validate_password(&new_password).map_err(CliFailure::error)?;

    let keep_current_session = !logout_all;
    let resp = api
        .change_password(
            &saved.token,
            &current_password,
            &new_password,
            keep_current_session,
        )
        .await?;
    drop(current_password);
    drop(new_password);

    let local_session_removed = if keep_current_session {
        let Some(new_token) = resp.token else {
            let _ = delete_session(&ctx.config_dir, &ctx.profile);
            return Err(CliFailure::error(
                "password was updated, but server did not return a rotated session token; local session removed — please sign in again",
            ));
        };
        let updated = SavedSession {
            server_url: saved.server_url.clone(),
            token: new_token,
            user: saved.user.clone(),
        };
        save_session(&ctx.config_dir, &ctx.profile, &updated)?;
        false
    } else {
        delete_session(&ctx.config_dir, &ctx.profile)?;
        true
    };

    if ctx.json_output {
        print_json(&json!({
            "password_changed": true,
            "revoked_sessions": resp.revoked_sessions,
            "session_rotated": resp.session_rotated,
            "local_session_removed": local_session_removed,
            "profile": ctx.profile,
            "username": saved.user.username,
            "server_url": saved.server_url,
        }))?;
    } else if keep_current_session {
        println!(
            "Password changed for @{} on {} [profile: {}] (session rotated; {} previous session(s) revoked).",
            sanitize_terminal_text(&saved.user.username, false),
            sanitize_terminal_text(&saved.server_url, false),
            sanitize_terminal_text(&ctx.profile, false),
            resp.revoked_sessions
        );
    } else {
        println!(
            "Password changed for @{} on {} [profile: {}] ({} session(s) revoked; local profile removed).",
            sanitize_terminal_text(&saved.user.username, false),
            sanitize_terminal_text(&saved.server_url, false),
            sanitize_terminal_text(&ctx.profile, false),
            resp.revoked_sessions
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

fn parse_two_passwords_stdin(
    raw: &str,
) -> Result<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>), CliFailure> {
    let trimmed = strip_trailing_newline(raw);
    let mut parts = trimmed.split('\n');
    let first = parts.next();
    let second = parts.next();
    let third = parts.next();
    match (first, second, third) {
        (Some(cur), Some(new), None) => Ok((
            zeroize::Zeroizing::new(cur.strip_suffix('\r').unwrap_or(cur).to_string()),
            zeroize::Zeroizing::new(new.strip_suffix('\r').unwrap_or(new).to_string()),
        )),
        _ => Err(CliFailure::error(
            "--password-stdin for `change-password` expects exactly two lines: current password on line 1, new password on line 2",
        )),
    }
}

async fn resolve_change_passwords(
    source: ChangePasswordSource,
) -> Result<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>), CliFailure> {
    match source {
        ChangePasswordSource::Stdin => {
            let raw = read_bounded_secret(io::stdin(), "stdin", "password")?;
            parse_two_passwords_stdin(&raw)
        }
        ChangePasswordSource::Separate {
            current_file,
            new_file,
        } => {
            let current = match current_file {
                Some(path) => read_password_file(&path, "current password")?,
                None => {
                    if let Ok(env_pw) = std::env::var("MESSENGER_CURRENT_PASSWORD")
                        && !env_pw.is_empty()
                    {
                        zeroize::Zeroizing::new(env_pw)
                    } else if io::stdin().is_terminal() {
                        prompt_hidden_secret(
                            "Current password: ",
                            "current password",
                            "set MESSENGER_CURRENT_PASSWORD or pass --password-stdin / --current-password-file <PATH>",
                        )
                        .await?
                    } else {
                        return Err(CliFailure::error(
                            "missing current password: set MESSENGER_CURRENT_PASSWORD, pass --password-stdin / --current-password-file <PATH>, or run interactively in a terminal",
                        ));
                    }
                }
            };

            let new = match new_file {
                Some(path) => read_password_file(&path, "new password")?,
                None => {
                    if let Ok(env_pw) = std::env::var("MESSENGER_NEW_PASSWORD")
                        && !env_pw.is_empty()
                    {
                        zeroize::Zeroizing::new(env_pw)
                    } else if io::stdin().is_terminal() {
                        let first = prompt_hidden_secret(
                            "New password: ",
                            "new password",
                            "set MESSENGER_NEW_PASSWORD or pass --password-stdin / --new-password-file <PATH>",
                        )
                        .await?;
                        let second = prompt_hidden_secret(
                            "Confirm new password: ",
                            "new password",
                            "set MESSENGER_NEW_PASSWORD or pass --password-stdin / --new-password-file <PATH>",
                        )
                        .await?;
                        if *first != *second {
                            return Err(CliFailure::error("new passwords do not match"));
                        }
                        first
                    } else {
                        return Err(CliFailure::error(
                            "missing new password: set MESSENGER_NEW_PASSWORD, pass --password-stdin / --new-password-file <PATH>, or run interactively in a terminal",
                        ));
                    }
                }
            };

            Ok((current, new))
        }
    }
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
        PasswordSource::File(path) => read_password_file(&path, "password"),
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
            let raw = read_secret_file(&path, "invite code")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_two_passwords_from_stdin_and_rejects_malformed() {
        let (cur, new) = parse_two_passwords_stdin("old-pass-123\nnew-pass-456\n").unwrap();
        assert_eq!(&*cur, "old-pass-123");
        assert_eq!(&*new, "new-pass-456");

        let (cur, new) = parse_two_passwords_stdin("old-pass-123\r\nnew-pass-456\r\n").unwrap();
        assert_eq!(&*cur, "old-pass-123");
        assert_eq!(&*new, "new-pass-456");

        let (cur, new) = parse_two_passwords_stdin("old-pass-123\nnew-pass-456").unwrap();
        assert_eq!(&*cur, "old-pass-123");
        assert_eq!(&*new, "new-pass-456");

        let one_line = parse_two_passwords_stdin("only-one-secret\n").unwrap_err();
        assert!(!one_line.message.contains("only-one-secret"));

        let three_lines = parse_two_passwords_stdin("s1\ns2\ns3\n").unwrap_err();
        assert!(!three_lines.message.contains("s1"));
        assert!(!three_lines.message.contains("s2"));
        assert!(!three_lines.message.contains("s3"));
    }

    #[tokio::test]
    async fn self_revocation_deletes_local_profile_from_json_without_set_cookie() {
        use axum::Json;
        use axum::extract::Path as AxumPath;
        use axum::http::header::SET_COOKIE;
        use axum::response::IntoResponse;
        use axum::routing::delete;
        use tokio::net::TcpListener;

        let self_id = Uuid::new_v4();
        let other_id = Uuid::new_v4();

        let app = axum::Router::new().route(
            "/api/v1/sessions/{id}",
            delete(move |AxumPath(id): AxumPath<Uuid>| async move {
                if id == self_id {
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({ "revoked_current": true })),
                    )
                        .into_response()
                } else {
                    (
                        axum::http::StatusCode::OK,
                        [(SET_COOKIE, "messenger_session=; Path=/; Max-Age=0")],
                        Json(json!({ "revoked_current": false })),
                    )
                        .into_response()
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let saved = SavedSession {
            server_url: format!("http://{addr}"),
            token: "test-session-token".into(),
            user: crate::models::User {
                id: Uuid::new_v4(),
                username: "alice".into(),
                created_at: crate::models::utc_now_micros(),
            },
        };
        save_session(dir.path(), "alice", &saved).unwrap();

        let ctx = CliContext {
            config_dir: dir.path().to_path_buf(),
            profile: "alice".into(),
            explicit_server: None,
            ca_cert: None,
            json_output: true,
        };

        // Revoking another session preserves the local profile even if Set-Cookie is present.
        let code = run_sessions(
            &ctx,
            SessionsCommand::Revoke {
                session_id: other_id.to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert!(load_session(dir.path(), "alice").unwrap().is_some());

        // Revoking the current session deletes the local profile based on JSON revoked_current: true
        // with no Set-Cookie header.
        let code = run_sessions(
            &ctx,
            SessionsCommand::Revoke {
                session_id: self_id.to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert!(load_session(dir.path(), "alice").unwrap().is_none());

        task.abort();
    }

    #[tokio::test]
    async fn change_password_403_preserves_local_profile() {
        use axum::Json;
        use axum::routing::post;
        use tokio::net::TcpListener;

        let app = axum::Router::new().route(
            "/api/v1/auth/change-password",
            post(|| async {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": {
                            "code": "invalid_current_password",
                            "message": "current password is incorrect"
                        }
                    })),
                )
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let saved = SavedSession {
            server_url: format!("http://{addr}"),
            token: "test-session-token".into(),
            user: crate::models::User {
                id: Uuid::new_v4(),
                username: "alice".into(),
                created_at: crate::models::utc_now_micros(),
            },
        };
        save_session(dir.path(), "alice", &saved).unwrap();

        let cur_file = dir.path().join("cur.pw");
        let new_file = dir.path().join("new.pw");
        std::fs::write(&cur_file, "wrong-current-pass\n").unwrap();
        std::fs::write(&new_file, "new-strong-password-123\n").unwrap();

        let ctx = CliContext {
            config_dir: dir.path().to_path_buf(),
            profile: "alice".into(),
            explicit_server: None,
            ca_cert: None,
            json_output: false,
        };

        for logout_all in [false, true] {
            let err = run_change_password(
                &ctx,
                ChangePasswordSource::Separate {
                    current_file: Some(cur_file.clone()),
                    new_file: Some(new_file.clone()),
                },
                logout_all,
            )
            .await
            .unwrap_err();
            assert!(
                err.message.contains("403") && err.message.contains("invalid_current_password"),
                "unexpected error for logout_all={logout_all}: {}",
                err.message
            );
            let still_saved = load_session(dir.path(), "alice")
                .unwrap()
                .expect("local profile must remain intact on 403 invalid_current_password");
            assert_eq!(still_saved.token, "test-session-token");
        }

        task.abort();
    }
}
