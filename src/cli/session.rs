use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::User;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSession {
    pub server_url: String,
    pub token: String,
    pub user: User,
}

impl fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedSession")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("user", &self.user)
            .finish()
    }
}

/// Validates a session profile name (1–64 ASCII `[a-zA-Z0-9._-]`, never `.` or `..`).
pub fn validate_profile(profile: &str) -> Result<String, String> {
    let trimmed = profile.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("profile name must be between 1 and 64 characters".into());
    }
    if trimmed == "." || trimmed == ".." {
        return Err("profile name cannot be '.' or '..'".into());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "profile name may only contain ASCII letters, digits, '_', '-', and '.'".into(),
        );
    }
    Ok(trimmed.to_string())
}

pub fn default_config_dir() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("MESSENGER_CONFIG_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("messenger"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(".config").join("messenger"));
        }
    }
    Err(
        "could not determine config directory (set MESSENGER_CONFIG_DIR, XDG_CONFIG_HOME, or HOME)"
            .into(),
    )
}

pub fn session_file_path(config_dir: &Path, profile: &str) -> Result<PathBuf, String> {
    let valid = validate_profile(profile)?;
    Ok(config_dir.join("sessions").join(format!("{valid}.json")))
}

pub fn load_session(config_dir: &Path, profile: &str) -> Result<Option<SavedSession>, String> {
    reject_symlink_if_exists(config_dir)?;
    let path = session_file_path(config_dir, profile)?;
    if let Some(sessions_dir) = path.parent() {
        reject_symlink_if_exists(sessions_dir)?;
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to read symlinked session file '{}'",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "session path '{}' is not a regular file",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "session file '{}' has overly permissive mode {:04o}; run `chmod 600` to restrict access",
                        path.display(),
                        mode
                    ));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to inspect session '{}': {err}",
                path.display()
            ));
        }
    }

    match fs::read_to_string(&path) {
        Ok(raw) => {
            let parsed: SavedSession = serde_json::from_str(&raw).map_err(|err| {
                format!(
                    "corrupted session file '{}': {err} (run `messenger logout` or sign in again)",
                    path.display()
                )
            })?;
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed to read session '{}': {err}", path.display())),
    }
}

pub fn save_session(
    config_dir: &Path,
    profile: &str,
    session: &SavedSession,
) -> Result<PathBuf, String> {
    let valid = validate_profile(profile)?;
    let path = config_dir.join("sessions").join(format!("{valid}.json"));
    let sessions_dir = path
        .parent()
        .ok_or_else(|| "invalid session file path".to_string())?;

    reject_symlink_if_exists(config_dir)?;
    create_private_dir(sessions_dir)?;
    reject_symlink_if_exists(&path)?;

    let encoded = serde_json::to_string_pretty(session)
        .map_err(|err| format!("failed to serialize session: {err}"))?;

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        valid,
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = sessions_dir.join(tmp_name);

    let mut file = create_private_file(&tmp_path)?;
    let write_res = file
        .write_all(encoded.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write session file: {err}"));
    }

    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to persist session file: {err}"));
    }

    Ok(path)
}

pub fn delete_session(config_dir: &Path, profile: &str) -> Result<bool, String> {
    let path = session_file_path(config_dir, profile)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to remove session file '{}': {err}",
            path.display()
        )),
    }
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to use symlinked path '{}'",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to inspect '{}': {err}", path.display())),
    }
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    reject_symlink_if_exists(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| format!("failed to create '{}': {err}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|err| format!("failed to inspect '{}': {err}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "session directory '{}' must be a regular directory",
                dir.display()
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("failed to tighten permissions on '{}': {err}", dir.display()))?;
        let mode = fs::symlink_metadata(dir)
            .map_err(|err| format!("failed to verify permissions on '{}': {err}", dir.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "session directory '{}' has overly permissive mode {:04o}",
                dir.display(),
                mode
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|err| format!("failed to create '{}': {err}", dir.display()))
    }
}

fn create_private_file(path: &Path) -> Result<fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("failed to create '{}': {err}", path.display()))
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| format!("failed to create '{}': {err}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::utc_now_micros;
    use tempfile::TempDir;

    #[test]
    fn validates_profile_names() {
        assert_eq!(validate_profile("alice").unwrap(), "alice");
        assert_eq!(validate_profile("work_1.dev-2").unwrap(), "work_1.dev-2");
        assert!(validate_profile("").is_err());
        assert!(validate_profile("..").is_err());
        assert!(validate_profile(".").is_err());
        assert!(validate_profile("a/b").is_err());
        assert!(validate_profile("bad name").is_err());
    }

    #[test]
    fn debug_redacts_session_token() {
        let session = SavedSession {
            server_url: "http://127.0.0.1:8080".into(),
            token: "SUPER-SECRET-TOKEN-999".into(),
            user: User {
                id: Uuid::new_v4(),
                username: "alice".into(),
                created_at: utc_now_micros(),
            },
        };
        let dbg = format!("{session:?}");
        assert!(!dbg.contains("SUPER-SECRET-TOKEN-999"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn round_trips_session_with_private_permissions() {
        let dir = TempDir::new().unwrap();
        let session = SavedSession {
            server_url: "http://127.0.0.1:8080".into(),
            token: "tok-123".into(),
            user: User {
                id: Uuid::new_v4(),
                username: "alice".into(),
                created_at: utc_now_micros(),
            },
        };

        let path = save_session(dir.path(), "alice", &session).unwrap();
        let loaded = load_session(dir.path(), "alice").unwrap().unwrap();
        assert_eq!(loaded, session);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);

            // World-readable session file must be rejected.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_session(dir.path(), "alice").is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            // Symlinked session file must be rejected.
            let target = dir.path().join("other.json");
            fs::write(&target, "{}").unwrap();
            let symlink_path = dir.path().join("sessions").join("evil.json");
            std::os::unix::fs::symlink(&target, &symlink_path).unwrap();
            assert!(load_session(dir.path(), "evil").is_err());
            assert!(save_session(dir.path(), "evil", &session).is_err());
        }

        assert!(delete_session(dir.path(), "alice").unwrap());
        assert!(load_session(dir.path(), "alice").unwrap().is_none());
    }
}
