use std::io::{self, Read};
use std::path::Path;

use super::{CliFailure, MAX_ADMIN_TOKEN_BYTES};

pub(super) fn strip_trailing_newline(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

/// Opens `path` after verifying it is a regular file (not a symlink) and reads
/// up to `MAX_ADMIN_TOKEN_BYTES` of UTF-8 text into a zeroizing buffer.
pub(super) fn read_secret_file(
    path: &Path,
    secret_name: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        CliFailure::error(format!(
            "failed to inspect {secret_name} file '{}': {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliFailure::error(format!(
            "{secret_name} path '{}' must be a regular file (not a symlink)",
            path.display()
        )));
    }
    let file = std::fs::File::open(path).map_err(|err| {
        CliFailure::error(format!(
            "failed to open {secret_name} file '{}': {err}",
            path.display()
        ))
    })?;
    read_bounded_secret(file, &path.display().to_string(), secret_name)
}

pub(super) fn read_password_file(
    path: &Path,
    secret_name: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    let raw = read_secret_file(path, secret_name)?;
    Ok(zeroize::Zeroizing::new(
        strip_trailing_newline(&raw).to_string(),
    ))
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

pub(super) async fn prompt_hidden_password(
    prompt: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    prompt_hidden_secret(
        prompt,
        "password",
        "set MESSENGER_PASSWORD or pass --password-stdin / --password-file <PATH>",
    )
    .await
}

#[cfg(unix)]
fn resolve_stty_path() -> &'static str {
    for candidate in ["/bin/stty", "/usr/bin/stty"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "stty"
}

#[cfg(unix)]
fn stty_command() -> std::process::Command {
    std::process::Command::new(resolve_stty_path())
}

#[cfg(unix)]
pub(super) async fn prompt_hidden_secret(
    prompt: &str,
    secret_name: &str,
    fallback_hint: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    use std::io::Write;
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
                let restored = stty_command()
                    .arg(state)
                    .stdin(Stdio::inherit())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if restored {
                    return;
                }
            }
            let _ = stty_command()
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

    let saved_state = stty_command()
        .arg("-g")
        .stdin(Stdio::inherit())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let disabled = stty_command()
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
pub(super) async fn prompt_hidden_secret(
    _prompt: &str,
    secret_name: &str,
    fallback_hint: &str,
) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    Err(CliFailure::error(format!(
        "refusing to prompt for {secret_name} because terminal echo suppression is not supported on this platform; {fallback_hint}"
    )))
}
