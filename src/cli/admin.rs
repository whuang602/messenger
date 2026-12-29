use std::io;

use serde_json::json;

use crate::cli::args::{AdminTokenSource, DEFAULT_SERVER_URL};
use crate::cli::client::normalize_admin_user_target;
use crate::cli::format::{
    format_admin_revoke_sessions, format_audit_report, format_health, format_users,
    format_validation_stats,
};
use crate::cli::session::load_session;

use super::auth::read_bounded_secret;
use super::{CliContext, CliFailure, print_json};

pub(super) async fn run_health(ctx: &CliContext) -> Result<u8, CliFailure> {
    let server_url = ctx
        .explicit_server
        .clone()
        .or_else(|| {
            load_session(&ctx.config_dir, &ctx.profile)
                .ok()
                .flatten()
                .map(|s| s.server_url)
        })
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
    let (status, health) = api.health().await?;
    if ctx.json_output {
        print_json(&health)?;
    } else {
        println!("{}", format_health(api.base_url(), &health));
    }
    Ok(if status.is_success() { 0 } else { 1 })
}

pub(super) async fn run_users(ctx: &CliContext) -> Result<u8, CliFailure> {
    let (api, saved) = ctx.require_session()?;
    let users = api.list_users(&saved.token).await?;
    if ctx.json_output {
        print_json(&json!({ "users": users }))?;
    } else {
        println!("{}", format_users(&users, saved.user.id));
    }
    Ok(0)
}

pub(super) async fn run_admin_validation(
    ctx: &CliContext,
    token_source: AdminTokenSource,
) -> Result<u8, CliFailure> {
    let token = resolve_admin_token(token_source)?;
    // Never implicitly reuse a user profile's server_url for ADMIN_TOKEN.
    let server_url = ctx
        .explicit_server
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
    let stats = api.storage_validation(&token).await?;
    if ctx.json_output {
        print_json(&stats)?;
    } else {
        println!("{}", format_validation_stats(&stats));
    }
    Ok(0)
}

pub(super) async fn run_admin_audit(
    ctx: &CliContext,
    token_source: AdminTokenSource,
) -> Result<u8, CliFailure> {
    let token = resolve_admin_token(token_source)?;
    // Never implicitly reuse a user profile's server_url for ADMIN_TOKEN.
    let server_url = ctx
        .explicit_server
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
    let report = api.storage_audit(&token).await?;
    if ctx.json_output {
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

pub(super) async fn run_admin_revoke_sessions(
    ctx: &CliContext,
    target: String,
    token_source: AdminTokenSource,
) -> Result<u8, CliFailure> {
    let safe_target = normalize_admin_user_target(&target).map_err(|err| {
        CliFailure::error(format!(
            "invalid user target: {}",
            match err {
                crate::cli::client::ClientError::InvalidUrl(msg) => msg,
                other => other.to_string(),
            }
        ))
    })?;
    let token = resolve_admin_token(token_source)?;
    // Never implicitly reuse a user profile's server_url for ADMIN_TOKEN.
    let server_url = ctx
        .explicit_server
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let api = ctx.build_client(&server_url)?;
    let resp = api.admin_revoke_user_sessions(&token, &safe_target).await?;
    drop(token);
    if ctx.json_output {
        print_json(&resp)?;
    } else {
        println!("{}", format_admin_revoke_sessions(&resp));
    }
    Ok(0)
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
