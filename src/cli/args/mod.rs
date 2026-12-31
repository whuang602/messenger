mod help;
pub use help::help_text;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

pub const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";
pub const DEFAULT_PROFILE: &str = "default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalOptions {
    pub server: Option<String>,
    pub profile: Option<String>,
    pub config_dir: Option<PathBuf>,
    pub ca_cert: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    pub global: GlobalOptions,
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTokenSource {
    Env,
    Stdin,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    EnvOrPrompt,
    Stdin,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteCodeSource {
    EnvOrPrompt,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversationTarget {
    DirectOrId(String),
    Group(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCommand {
    Create {
        name: String,
        members: Vec<String>,
        share_history: bool,
    },
    List,
    Members {
        group: String,
    },
    Add {
        group: String,
        user: String,
    },
    Remove {
        group: String,
        user: String,
    },
    Rename {
        group: String,
        new_name: String,
    },
    HistoryVisibility {
        group: String,
        share_history: bool,
    },
    Leave {
        group: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangePasswordSource {
    Stdin,
    Separate {
        current_file: Option<PathBuf>,
        new_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionsCommand {
    List,
    Revoke { session_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(Option<String>),
    Version,
    Health,
    Register {
        username: String,
        password_source: PasswordSource,
        invite_code_source: InviteCodeSource,
    },
    Login {
        username: String,
        password_source: PasswordSource,
    },
    Logout {
        all: bool,
        keep_current: bool,
    },
    ChangePassword {
        password_source: ChangePasswordSource,
        logout_all: bool,
    },
    Sessions(SessionsCommand),
    Whoami,
    Users,
    Chats,
    Group(GroupCommand),
    Send {
        target: ConversationTarget,
        body: Option<String>,
        image: Option<PathBuf>,
        read_stdin: bool,
    },
    Download {
        attachment_id: String,
        output: PathBuf,
    },
    History {
        target: ConversationTarget,
        limit: Option<usize>,
        before_seq: Option<i64>,
        after_seq: Option<i64>,
    },
    Chat {
        target: ConversationTarget,
        history: usize,
    },
    Read {
        target: ConversationTarget,
        seq: Option<i64>,
    },
    Watch,
    AdminValidation {
        token_source: AdminTokenSource,
    },
    AdminAudit {
        token_source: AdminTokenSource,
    },
    AdminRevokeSessions {
        target: String,
        token_source: AdminTokenSource,
    },
}

pub fn parse_args<I, S>(iter: I) -> Result<ParsedCli, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = iter.into_iter().map(Into::into).collect();
    let mut global = GlobalOptions {
        server: None,
        profile: None,
        config_dir: None,
        ca_cert: None,
        json: false,
    };

    let mut rest = Vec::new();
    let mut i = 0;
    let mut after_double_dash = false;

    while i < raw.len() {
        let arg = &raw[i];
        if after_double_dash {
            rest.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => {
                after_double_dash = true;
                rest.push(arg.clone());
                i += 1;
            }
            "-s" | "--server" => {
                let val = next_value(&raw, &mut i, arg)?;
                global.server = Some(val);
            }
            "-p" | "--profile" => {
                let val = next_value(&raw, &mut i, arg)?;
                global.profile = Some(val);
            }
            "--config-dir" => {
                let val = next_value(&raw, &mut i, arg)?;
                global.config_dir = Some(PathBuf::from(val));
            }
            "--ca-cert" => {
                let val = next_value(&raw, &mut i, arg)?;
                global.ca_cert = Some(PathBuf::from(val));
            }
            "--json" => {
                global.json = true;
                i += 1;
            }
            _ if arg.starts_with("--server=") => {
                global.server = Some(arg["--server=".len()..].to_string());
                i += 1;
            }
            _ if arg.starts_with("--profile=") => {
                global.profile = Some(arg["--profile=".len()..].to_string());
                i += 1;
            }
            _ if arg.starts_with("--config-dir=") => {
                global.config_dir = Some(PathBuf::from(&arg["--config-dir=".len()..]));
                i += 1;
            }
            _ if arg.starts_with("--ca-cert=") => {
                global.ca_cert = Some(PathBuf::from(&arg["--ca-cert=".len()..]));
                i += 1;
            }
            _ => {
                rest.push(arg.clone());
                i += 1;
            }
        }
    }

    if rest.is_empty() {
        return Ok(ParsedCli {
            global,
            command: Command::Help(None),
        });
    }

    let first = rest[0].as_str();
    match first {
        "-h" | "--help" | "help" => {
            let topic = rest.get(1).cloned();
            return Ok(ParsedCli {
                global,
                command: Command::Help(topic),
            });
        }
        "-V" | "--version" | "version" => {
            return Ok(ParsedCli {
                global,
                command: Command::Version,
            });
        }
        _ => {}
    }

    // Allow `<subcommand> --help` / `-h` before `--`.
    if has_help_flag(&rest[1..]) {
        return Ok(ParsedCli {
            global,
            command: Command::Help(Some(first.to_string())),
        });
    }

    let sub_args = &rest[1..];
    let command = match first {
        "health" => {
            ensure_no_args("health", sub_args)?;
            Command::Health
        }
        "register" => {
            let (username, password_source, invite_code_source) =
                parse_auth("register", sub_args, true)?;
            Command::Register {
                username,
                password_source,
                invite_code_source,
            }
        }
        "login" => {
            let (username, password_source, _) = parse_auth("login", sub_args, false)?;
            Command::Login {
                username,
                password_source,
            }
        }
        "logout" => parse_logout(sub_args)?,
        "change-password" => parse_change_password(sub_args)?,
        "sessions" | "session" => parse_sessions(sub_args)?,
        "whoami" => {
            ensure_no_args("whoami", sub_args)?;
            Command::Whoami
        }
        "users" => {
            ensure_no_args("users", sub_args)?;
            Command::Users
        }
        "chats" | "conversations" | "ls" => {
            ensure_no_args(first, sub_args)?;
            Command::Chats
        }
        "group" => parse_group(sub_args)?,
        "send" => parse_send(sub_args)?,
        "download" | "dl" => parse_download(sub_args)?,
        "history" | "messages" | "log" => parse_history(sub_args)?,
        "chat" => parse_chat(sub_args)?,
        "read" => parse_read(sub_args)?,
        "watch" => {
            ensure_no_args("watch", sub_args)?;
            Command::Watch
        }
        "admin" => parse_admin(sub_args)?,
        other => {
            return Err(format!(
                "unknown command '{other}'. Run `messenger --help` for usage."
            ));
        }
    };

    Ok(ParsedCli { global, command })
}

fn has_help_flag(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
    }
    false
}

fn next_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    let val = args
        .get(*i + 1)
        .ok_or_else(|| format!("missing value for {flag}"))?
        .clone();
    *i += 2;
    Ok(val)
}

fn ensure_no_args(cmd: &str, args: &[String]) -> Result<(), String> {
    if let Some(extra) = args.first() {
        return Err(format!("unexpected argument '{extra}' for `{cmd}`"));
    }
    Ok(())
}

fn parse_auth(
    cmd: &str,
    args: &[String],
    allow_invite_code: bool,
) -> Result<(String, PasswordSource, InviteCodeSource), String> {
    let mut positional = Vec::new();
    let mut password_source: Option<PasswordSource> = None;
    let mut invite_code_source: Option<InviteCodeSource> = None;
    let mut i = 0;
    let mut after_dd = false;

    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match arg.as_str() {
                "--password" | "-P" => {
                    return Err(
                        "--password is disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, set MESSENGER_PASSWORD, or pass --password-stdin / --password-file <PATH>"
                            .into(),
                    );
                }
                _ if arg.starts_with("--password=") => {
                    return Err(
                        "--password is disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, set MESSENGER_PASSWORD, or pass --password-stdin / --password-file <PATH>"
                            .into(),
                    );
                }
                "--password-stdin" => {
                    if password_source.is_some() {
                        return Err("cannot combine --password-stdin and --password-file".into());
                    }
                    password_source = Some(PasswordSource::Stdin);
                    i += 1;
                    continue;
                }
                "--password-file" => {
                    if password_source.is_some() {
                        return Err("cannot combine --password-stdin and --password-file".into());
                    }
                    let path = next_value(args, &mut i, arg)?;
                    if path.is_empty() {
                        return Err("missing file path for --password-file".into());
                    }
                    password_source = Some(PasswordSource::File(PathBuf::from(path)));
                    continue;
                }
                _ if arg.starts_with("--password-file=") => {
                    if password_source.is_some() {
                        return Err("cannot combine --password-stdin and --password-file".into());
                    }
                    let path = &arg["--password-file=".len()..];
                    if path.is_empty() {
                        return Err("missing file path for --password-file=".into());
                    }
                    password_source = Some(PasswordSource::File(PathBuf::from(path)));
                    i += 1;
                    continue;
                }
                "--invite-code" if allow_invite_code => {
                    return Err(
                        "--invite-code is disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, set MESSENGER_INVITE_CODE, or pass --invite-code-file <PATH>"
                            .into(),
                    );
                }
                _ if allow_invite_code && arg.starts_with("--invite-code=") => {
                    return Err(
                        "--invite-code is disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, set MESSENGER_INVITE_CODE, or pass --invite-code-file <PATH>"
                            .into(),
                    );
                }
                "--invite-code-file" if allow_invite_code => {
                    if invite_code_source.is_some() {
                        return Err("cannot specify --invite-code-file more than once".into());
                    }
                    let path = next_value(args, &mut i, arg)?;
                    if path.is_empty() {
                        return Err("missing file path for --invite-code-file".into());
                    }
                    invite_code_source = Some(InviteCodeSource::File(PathBuf::from(path)));
                    continue;
                }
                _ if allow_invite_code && arg.starts_with("--invite-code-file=") => {
                    if invite_code_source.is_some() {
                        return Err("cannot specify --invite-code-file more than once".into());
                    }
                    let path = &arg["--invite-code-file=".len()..];
                    if path.is_empty() {
                        return Err("missing file path for --invite-code-file=".into());
                    }
                    invite_code_source = Some(InviteCodeSource::File(PathBuf::from(path)));
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    let supported = if allow_invite_code {
                        "--password-stdin, --password-file <PATH>, --invite-code-file <PATH>"
                    } else {
                        "--password-stdin, --password-file <PATH>"
                    };
                    return Err(format!(
                        "unknown option for `{cmd}` (supported options: {supported})"
                    ));
                }
                _ => {}
            }
        }
        positional.push(arg.clone());
        i += 1;
    }

    if positional.is_empty() {
        return Err(format!("missing required argument <username> for `{cmd}`"));
    }
    if positional.len() > 1 {
        return Err(format!(
            "unexpected extra argument for `{cmd}` (pass secrets via interactive prompt, environment variables, --password-stdin, or --*-file — never as a CLI argument)"
        ));
    }
    Ok((
        positional.remove(0),
        password_source.unwrap_or(PasswordSource::EnvOrPrompt),
        invite_code_source.unwrap_or(InviteCodeSource::EnvOrPrompt),
    ))
}

fn parse_logout(args: &[String]) -> Result<Command, String> {
    let mut all = false;
    let mut keep_current = false;
    for arg in args {
        match arg.as_str() {
            "--all" => all = true,
            "--keep-current" => keep_current = true,
            _ if arg.starts_with('-') => {
                return Err(format!(
                    "unknown option '{arg}' for `logout` (supported options: --all, --keep-current)"
                ));
            }
            _ => {
                return Err(format!("unexpected argument '{arg}' for `logout`"));
            }
        }
    }
    if keep_current && !all {
        return Err("--keep-current requires --all".into());
    }
    Ok(Command::Logout { all, keep_current })
}

fn parse_sessions(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(Command::Sessions(SessionsCommand::List));
    };
    let rest = &args[1..];
    match sub {
        "list" | "ls" => {
            ensure_no_args("sessions list", rest)?;
            Ok(Command::Sessions(SessionsCommand::List))
        }
        "revoke" | "rm" => {
            let mut pos = collect_group_positionals("sessions revoke", rest)?;
            if pos.len() != 1 {
                return Err("usage: messenger sessions revoke <session_id>".into());
            }
            Ok(Command::Sessions(SessionsCommand::Revoke {
                session_id: pos.remove(0),
            }))
        }
        other => Err(format!(
            "unknown sessions subcommand '{other}' (expected `list` or `revoke <session_id>`)"
        )),
    }
}

fn parse_change_password(args: &[String]) -> Result<Command, String> {
    let mut logout_all = false;
    let mut password_stdin = false;
    let mut current_file: Option<PathBuf> = None;
    let mut new_file: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--logout-all" => {
                logout_all = true;
                i += 1;
            }
            "--password"
            | "-P"
            | "--current-password"
            | "--new-password" => {
                return Err(
                    "password CLI flags are disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, MESSENGER_CURRENT_PASSWORD / MESSENGER_NEW_PASSWORD, --password-stdin, or --current-password-file / --new-password-file <PATH>"
                        .into(),
                );
            }
            _ if arg.starts_with("--password=")
                || arg.starts_with("--current-password=")
                || arg.starts_with("--new-password=") =>
            {
                return Err(
                    "password CLI flags are disabled because CLI arguments expose secrets in process listings and shell history; use the interactive prompt, MESSENGER_CURRENT_PASSWORD / MESSENGER_NEW_PASSWORD, --password-stdin, or --current-password-file / --new-password-file <PATH>"
                        .into(),
                );
            }
            "--password-stdin" => {
                if password_stdin {
                    return Err("cannot specify --password-stdin more than once".into());
                }
                if current_file.is_some() || new_file.is_some() {
                    return Err(
                        "cannot combine --password-stdin with --current-password-file or --new-password-file"
                            .into(),
                    );
                }
                password_stdin = true;
                i += 1;
            }
            "--current-password-file" => {
                if password_stdin {
                    return Err(
                        "cannot combine --password-stdin with --current-password-file or --new-password-file"
                            .into(),
                    );
                }
                if current_file.is_some() {
                    return Err("cannot specify --current-password-file more than once".into());
                }
                let path = next_value(args, &mut i, arg)?;
                if path.is_empty() {
                    return Err("missing file path for --current-password-file".into());
                }
                current_file = Some(PathBuf::from(path));
            }
            _ if arg.starts_with("--current-password-file=") => {
                if password_stdin {
                    return Err(
                        "cannot combine --password-stdin with --current-password-file or --new-password-file"
                            .into(),
                    );
                }
                if current_file.is_some() {
                    return Err("cannot specify --current-password-file more than once".into());
                }
                let path = &arg["--current-password-file=".len()..];
                if path.is_empty() {
                    return Err("missing file path for --current-password-file=".into());
                }
                current_file = Some(PathBuf::from(path));
                i += 1;
            }
            "--new-password-file" => {
                if password_stdin {
                    return Err(
                        "cannot combine --password-stdin with --current-password-file or --new-password-file"
                            .into(),
                    );
                }
                if new_file.is_some() {
                    return Err("cannot specify --new-password-file more than once".into());
                }
                let path = next_value(args, &mut i, arg)?;
                if path.is_empty() {
                    return Err("missing file path for --new-password-file".into());
                }
                new_file = Some(PathBuf::from(path));
            }
            _ if arg.starts_with("--new-password-file=") => {
                if password_stdin {
                    return Err(
                        "cannot combine --password-stdin with --current-password-file or --new-password-file"
                            .into(),
                    );
                }
                if new_file.is_some() {
                    return Err("cannot specify --new-password-file more than once".into());
                }
                let path = &arg["--new-password-file=".len()..];
                if path.is_empty() {
                    return Err("missing file path for --new-password-file=".into());
                }
                new_file = Some(PathBuf::from(path));
                i += 1;
            }
            _ if arg.starts_with('-') => {
                return Err(
                    "unknown option for `change-password` (supported options: --logout-all, --password-stdin, --current-password-file <PATH>, --new-password-file <PATH>)"
                        .into(),
                );
            }
            _ => {
                return Err(
                    "unexpected positional argument for `change-password` (pass passwords via interactive prompt, MESSENGER_CURRENT_PASSWORD / MESSENGER_NEW_PASSWORD, --password-stdin, or --*-password-file — never as a CLI argument)"
                        .into(),
                );
            }
        }
    }

    let password_source = if password_stdin {
        ChangePasswordSource::Stdin
    } else {
        ChangePasswordSource::Separate {
            current_file,
            new_file,
        }
    };

    Ok(Command::ChangePassword {
        password_source,
        logout_all,
    })
}

fn parse_group(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "missing group subcommand: expected `create`, `list`, `members`, `add`, `remove`, `rename`, `history-visibility`, or `leave`. Run `messenger help group`."
                .into(),
        );
    };
    let rest = &args[1..];
    match sub {
        "create" => {
            let mut pos = Vec::new();
            let mut share_history = false;
            let mut after_dd = false;
            for arg in rest {
                if !after_dd && arg == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd {
                    if arg == "--share-history" {
                        share_history = true;
                        continue;
                    }
                    if arg.starts_with('-') {
                        return Err(format!("unknown option '{arg}' for `group create`"));
                    }
                }
                pos.push(arg.clone());
            }
            if pos.len() < 2 {
                return Err(
                    "usage: messenger group create [--share-history] <name> <@user1> [@user2 ...]"
                        .into(),
                );
            }
            let name = pos.remove(0);
            Ok(Command::Group(GroupCommand::Create {
                name,
                members: pos,
                share_history,
            }))
        }
        "list" | "ls" => {
            ensure_no_args("group list", rest)?;
            Ok(Command::Group(GroupCommand::List))
        }
        "members" => {
            let mut pos = collect_group_positionals("group members", rest)?;
            if pos.len() != 1 {
                return Err("usage: messenger group members <group>".into());
            }
            Ok(Command::Group(GroupCommand::Members {
                group: pos.remove(0),
            }))
        }
        "add" => {
            let mut pos = collect_group_positionals("group add", rest)?;
            if pos.len() != 2 {
                return Err("usage: messenger group add <group> <@username>".into());
            }
            let group = pos.remove(0);
            let user = pos.remove(0);
            Ok(Command::Group(GroupCommand::Add { group, user }))
        }
        "remove" | "rm" => {
            let mut pos = collect_group_positionals("group remove", rest)?;
            if pos.len() != 2 {
                return Err("usage: messenger group remove <group> <@username>".into());
            }
            let group = pos.remove(0);
            let user = pos.remove(0);
            Ok(Command::Group(GroupCommand::Remove { group, user }))
        }
        "rename" => {
            let mut pos = collect_group_positionals("group rename", rest)?;
            if pos.len() != 2 {
                return Err("usage: messenger group rename <group> <new-name>".into());
            }
            let group = pos.remove(0);
            let new_name = pos.remove(0);
            Ok(Command::Group(GroupCommand::Rename { group, new_name }))
        }
        "history-visibility" => {
            let mut pos = collect_group_positionals("group history-visibility", rest)?;
            if pos.len() != 2 {
                return Err(
                    "usage: messenger group history-visibility <group> <on|off>".into(),
                );
            }
            let group = pos.remove(0);
            let raw_mode = pos.remove(0);
            let share_history = match raw_mode.trim().to_ascii_lowercase().as_str() {
                "on" => true,
                "off" => false,
                other => {
                    return Err(format!(
                        "invalid history visibility '{other}': expected `on` or `off`"
                    ));
                }
            };
            Ok(Command::Group(GroupCommand::HistoryVisibility {
                group,
                share_history,
            }))
        }
        "leave" => {
            let mut pos = collect_group_positionals("group leave", rest)?;
            if pos.len() != 1 {
                return Err("usage: messenger group leave <group>".into());
            }
            Ok(Command::Group(GroupCommand::Leave {
                group: pos.remove(0),
            }))
        }
        other => Err(format!(
            "unknown group subcommand '{other}' (expected `create`, `list`, `members`, `add`, `remove`, `rename`, `history-visibility`, or `leave`)"
        )),
    }
}

fn collect_group_positionals(cmd: &str, args: &[String]) -> Result<Vec<String>, String> {
    let mut pos = Vec::new();
    let mut after_dd = false;
    for arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            return Err(format!("unknown option '{arg}' for `{cmd}`"));
        }
        pos.push(arg.clone());
    }
    Ok(pos)
}

fn set_group_option(group: &mut Option<String>, val: String, flag: &str) -> Result<(), String> {
    if group.is_some() {
        return Err("cannot specify --group more than once".into());
    }
    if val.trim().is_empty() {
        return Err(format!("missing group name or ID for {flag}"));
    }
    *group = Some(val);
    Ok(())
}

/// Consumes `-g <val>`, `--group <val>`, or `--group=<val>` at `args[*i]`.
fn try_take_group_flag(
    args: &[String],
    i: &mut usize,
    group: &mut Option<String>,
) -> Result<bool, String> {
    let arg = &args[*i];
    if matches!(arg.as_str(), "-g" | "--group") {
        let val = next_value(args, i, arg)?;
        set_group_option(group, val, arg)?;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--group=") {
        set_group_option(group, val.to_string(), "--group=")?;
        *i += 1;
        return Ok(true);
    }
    Ok(false)
}

/// Consumes a flag matching any of `exact` (consuming the next argument) or any of
/// `eq_prefixes` (`--flag=<val>`), returning `(matched_flag, value)`.
fn try_take_flag(
    args: &[String],
    i: &mut usize,
    exact: &[&str],
    eq_prefixes: &[&str],
) -> Result<Option<(String, String)>, String> {
    let arg = &args[*i];
    if exact.contains(&arg.as_str()) {
        let flag = arg.clone();
        let val = next_value(args, i, &flag)?;
        return Ok(Some((flag, val)));
    }
    for prefix in eq_prefixes {
        if let Some(rest) = arg.strip_prefix(prefix) {
            *i += 1;
            return Ok(Some(((*prefix).to_string(), rest.to_string())));
        }
    }
    Ok(None)
}

fn resolve_target_option(
    group: Option<String>,
    target: Option<String>,
    missing_usage: &str,
) -> Result<ConversationTarget, String> {
    match (group, target) {
        (Some(_), Some(_)) => Err("cannot combine --group with a positional target".into()),
        (Some(g), None) => Ok(ConversationTarget::Group(g)),
        (None, Some(t)) => Ok(ConversationTarget::DirectOrId(t)),
        (None, None) => Err(missing_usage.to_string()),
    }
}

fn parse_send(args: &[String]) -> Result<Command, String> {
    let mut positional = Vec::new();
    let mut image: Option<PathBuf> = None;
    let mut group: Option<String> = None;
    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if try_take_group_flag(args, &mut i, &mut group)? {
                continue;
            }
            if let Some((flag, path)) =
                try_take_flag(args, &mut i, &["-i", "--image"], &["--image="])?
            {
                if image.is_some() {
                    return Err("cannot specify --image more than once".into());
                }
                if path.is_empty() {
                    return Err(format!("missing file path for {flag}"));
                }
                image = Some(PathBuf::from(path));
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                return Err(format!("unknown option '{arg}' for `send`"));
            }
        }
        positional.push(arg.clone());
        i += 1;
    }

    let target = if let Some(group_ref) = group {
        ConversationTarget::Group(group_ref)
    } else {
        if positional.is_empty() {
            return Err(
                "missing target: usage `messenger send [--image <path>] <@user|uuid> [message...]` or `messenger send --group <group> [--image <path>] [message...]`"
                    .into(),
            );
        }
        ConversationTarget::DirectOrId(positional.remove(0))
    };

    let explicit_stdin = positional.len() == 1 && positional[0] == "-";
    let (body, read_stdin) = if explicit_stdin {
        (None, true)
    } else if positional.is_empty() {
        // When attaching an image with no message arguments, default to an empty caption
        // instead of blocking on stdin. Pass `-` explicitly to read a caption from stdin.
        (None, image.is_none())
    } else {
        (Some(positional.join(" ")), false)
    };

    Ok(Command::Send {
        target,
        body,
        image,
        read_stdin,
    })
}

fn parse_download(args: &[String]) -> Result<Command, String> {
    let mut positional = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if let Some((_, path)) =
                try_take_flag(args, &mut i, &["-o", "--output"], &["--output="])?
            {
                output = Some(PathBuf::from(path));
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!("unknown option '{arg}' for `download`"));
            }
        }
        positional.push(arg.clone());
        i += 1;
    }

    let attachment_id = positional
        .first()
        .cloned()
        .ok_or_else(|| "usage: messenger download <attachment-id> <output-path>".to_string())?;
    let out_path = match (output, positional.get(1)) {
        (Some(p), None) => p,
        (None, Some(p)) => PathBuf::from(p),
        (Some(_), Some(_)) => {
            return Err("specify output path either positionally or with --output, not both".into());
        }
        (None, None) => {
            return Err("usage: messenger download <attachment-id> <output-path>".into());
        }
    };
    if positional.len() > 2 {
        return Err(format!(
            "unexpected extra argument '{}' for `download`",
            positional[2]
        ));
    }
    Ok(Command::Download {
        attachment_id,
        output: out_path,
    })
}

fn parse_history(args: &[String]) -> Result<Command, String> {
    let mut target: Option<String> = None;
    let mut group: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut before_seq: Option<i64> = None;
    let mut after_seq: Option<i64> = None;

    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if try_take_group_flag(args, &mut i, &mut group)? {
                continue;
            }
            if let Some((flag, v)) =
                try_take_flag(args, &mut i, &["-n", "--limit"], &["--limit="])?
            {
                limit = Some(parse_usize(&v, &flag)?);
                continue;
            }
            if let Some((flag, v)) = try_take_flag(
                args,
                &mut i,
                &["--before-seq", "--before"],
                &["--before-seq=", "--before="],
            )? {
                before_seq = Some(parse_i64(&v, &flag)?);
                continue;
            }
            if let Some((flag, v)) = try_take_flag(
                args,
                &mut i,
                &["--after-seq", "--after"],
                &["--after-seq=", "--after="],
            )? {
                after_seq = Some(parse_i64(&v, &flag)?);
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!("unknown option '{arg}' for `history`"));
            }
        }
        if target.is_some() {
            return Err(format!("unexpected argument '{arg}' for `history`"));
        }
        target = Some(arg.clone());
        i += 1;
    }

    if before_seq.is_some() && after_seq.is_some() {
        return Err("cannot combine --before-seq and --after-seq".into());
    }

    let target = resolve_target_option(
        group,
        target,
        "missing target: usage `messenger history <@user|conversation-id> [--limit N]` or `messenger history --group <group> [--limit N]`",
    )?;

    Ok(Command::History {
        target,
        limit,
        before_seq,
        after_seq,
    })
}

fn parse_chat(args: &[String]) -> Result<Command, String> {
    let mut target: Option<String> = None;
    let mut group: Option<String> = None;
    let mut history: usize = 20;

    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if try_take_group_flag(args, &mut i, &mut group)? {
                continue;
            }
            if let Some((flag, v)) =
                try_take_flag(args, &mut i, &["-n", "--history"], &["--history="])?
            {
                history = parse_usize(&v, &flag)?;
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!("unknown option '{arg}' for `chat`"));
            }
        }
        if target.is_some() {
            return Err(format!("unexpected argument '{arg}' for `chat`"));
        }
        target = Some(arg.clone());
        i += 1;
    }

    let target = resolve_target_option(
        group,
        target,
        "missing target: usage `messenger chat <@user|conversation-id>` or `messenger chat --group <group>`",
    )?;

    Ok(Command::Chat { target, history })
}

fn parse_read(args: &[String]) -> Result<Command, String> {
    let mut target: Option<String> = None;
    let mut group: Option<String> = None;
    let mut seq: Option<i64> = None;

    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if try_take_group_flag(args, &mut i, &mut group)? {
                continue;
            }
            if let Some((flag, v)) = try_take_flag(args, &mut i, &["--seq"], &["--seq="])? {
                seq = Some(parse_i64(&v, &flag)?);
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!("unknown option '{arg}' for `read`"));
            }
        }
        if target.is_some() {
            return Err(format!("unexpected argument '{arg}' for `read`"));
        }
        target = Some(arg.clone());
        i += 1;
    }

    let target = resolve_target_option(
        group,
        target,
        "missing target: usage `messenger read <@user|conversation-id> [--seq N]` or `messenger read --group <group> [--seq N]`",
    )?;

    Ok(Command::Read { target, seq })
}

fn parse_admin(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "missing admin subcommand: expected `validation`, `audit`, or `revoke-sessions`. Run `messenger help admin`."
                .into(),
        );
    };

    let accepts_target = sub == "revoke-sessions";
    let mut token_source: Option<AdminTokenSource> = None;
    let mut target: Option<String> = None;
    let mut after_dd = false;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if arg == "--admin-token" || arg.starts_with("--admin-token=") {
                return Err(
                    "--admin-token is disabled because CLI arguments expose secrets in process listings and shell history; set ADMIN_TOKEN or pass --admin-token-stdin / --admin-token-file <PATH>"
                        .into(),
                );
            }
            if arg == "--admin-token-stdin" {
                if token_source.is_some() {
                    return Err("cannot combine --admin-token-stdin and --admin-token-file".into());
                }
                token_source = Some(AdminTokenSource::Stdin);
                i += 1;
                continue;
            }
            if let Some((flag, path)) =
                try_take_flag(args, &mut i, &["--admin-token-file"], &["--admin-token-file="])?
            {
                if token_source.is_some() {
                    return Err("cannot combine --admin-token-stdin and --admin-token-file".into());
                }
                if path.is_empty() {
                    return Err(format!("missing file path for {flag}"));
                }
                token_source = Some(AdminTokenSource::File(PathBuf::from(path)));
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!(
                    "unknown option for `admin {sub}` (supported options: --admin-token-stdin, --admin-token-file <PATH>)"
                ));
            }
        }
        if accepts_target && target.is_none() {
            target = Some(arg.clone());
            i += 1;
            continue;
        }
        return Err(format!(
            "unexpected argument for `admin {sub}` (set ADMIN_TOKEN or pass --admin-token-stdin / --admin-token-file <PATH>)"
        ));
    }

    let token_source = token_source.unwrap_or(AdminTokenSource::Env);
    match sub {
        "validation" | "stats" => Ok(Command::AdminValidation { token_source }),
        "audit" => Ok(Command::AdminAudit { token_source }),
        "revoke-sessions" => {
            let target = target.ok_or_else(|| {
                "usage: messenger admin revoke-sessions <user_id|@username> [--admin-token-stdin | --admin-token-file <PATH>]"
                    .to_string()
            })?;
            Ok(Command::AdminRevokeSessions {
                target,
                token_source,
            })
        }
        other => Err(format!(
            "unknown admin subcommand '{other}' (expected `validation`, `audit`, or `revoke-sessions`)"
        )),
    }
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    let flag = flag.trim_end_matches('=');
    raw.parse::<usize>()
        .map_err(|_| format!("invalid positive integer '{raw}' for {flag}"))
}

fn parse_i64(raw: &str, flag: &str) -> Result<i64, String> {
    let flag = flag.trim_end_matches('=');
    let val = raw
        .parse::<i64>()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))?;
    if val < 0 {
        return Err(format!("{flag} must be non-negative"));
    }
    Ok(val)
}
