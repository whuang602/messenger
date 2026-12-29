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
            match arg.as_str() {
                "-g" | "--group" => {
                    let val = next_value(args, &mut i, arg)?;
                    set_group_option(&mut group, val, arg)?;
                    continue;
                }
                _ if arg.starts_with("--group=") => {
                    let val = arg["--group=".len()..].to_string();
                    set_group_option(&mut group, val, "--group=")?;
                    i += 1;
                    continue;
                }
                "-i" | "--image" => {
                    if image.is_some() {
                        return Err("cannot specify --image more than once".into());
                    }
                    let path = next_value(args, &mut i, arg)?;
                    if path.is_empty() {
                        return Err(format!("missing file path for {arg}"));
                    }
                    image = Some(PathBuf::from(path));
                    continue;
                }
                _ if arg.starts_with("--image=") => {
                    if image.is_some() {
                        return Err("cannot specify --image more than once".into());
                    }
                    let path = &arg["--image=".len()..];
                    if path.is_empty() {
                        return Err("missing file path for --image=".into());
                    }
                    image = Some(PathBuf::from(path));
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') && arg != "-" => {
                    return Err(format!("unknown option '{arg}' for `send`"));
                }
                _ => {}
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
            match arg.as_str() {
                "-o" | "--output" => {
                    output = Some(PathBuf::from(next_value(args, &mut i, arg)?));
                    continue;
                }
                _ if arg.starts_with("--output=") => {
                    output = Some(PathBuf::from(&arg["--output=".len()..]));
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    return Err(format!("unknown option '{arg}' for `download`"));
                }
                _ => {}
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
            match arg.as_str() {
                "-g" | "--group" => {
                    let val = next_value(args, &mut i, arg)?;
                    set_group_option(&mut group, val, arg)?;
                    continue;
                }
                _ if arg.starts_with("--group=") => {
                    let val = arg["--group=".len()..].to_string();
                    set_group_option(&mut group, val, "--group=")?;
                    i += 1;
                    continue;
                }
                "-n" | "--limit" => {
                    let v = next_value(args, &mut i, arg)?;
                    limit = Some(parse_usize(&v, arg)?);
                    continue;
                }
                "--before-seq" | "--before" => {
                    let v = next_value(args, &mut i, arg)?;
                    before_seq = Some(parse_i64(&v, arg)?);
                    continue;
                }
                "--after-seq" | "--after" => {
                    let v = next_value(args, &mut i, arg)?;
                    after_seq = Some(parse_i64(&v, arg)?);
                    continue;
                }
                _ if arg.starts_with("--limit=") => {
                    limit = Some(parse_usize(&arg["--limit=".len()..], "--limit")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with("--before-seq=") => {
                    before_seq = Some(parse_i64(&arg["--before-seq=".len()..], "--before-seq")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with("--before=") => {
                    before_seq = Some(parse_i64(&arg["--before=".len()..], "--before")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with("--after-seq=") => {
                    after_seq = Some(parse_i64(&arg["--after-seq=".len()..], "--after-seq")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with("--after=") => {
                    after_seq = Some(parse_i64(&arg["--after=".len()..], "--after")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    return Err(format!("unknown option '{arg}' for `history`"));
                }
                _ => {}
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

    let target = match (group, target) {
        (Some(_), Some(_)) => {
            return Err("cannot combine --group with a positional target".into());
        }
        (Some(g), None) => ConversationTarget::Group(g),
        (None, Some(t)) => ConversationTarget::DirectOrId(t),
        (None, None) => {
            return Err(
                "missing target: usage `messenger history <@user|conversation-id> [--limit N]` or `messenger history --group <group> [--limit N]`"
                    .into(),
            );
        }
    };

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
            match arg.as_str() {
                "-g" | "--group" => {
                    let val = next_value(args, &mut i, arg)?;
                    set_group_option(&mut group, val, arg)?;
                    continue;
                }
                _ if arg.starts_with("--group=") => {
                    let val = arg["--group=".len()..].to_string();
                    set_group_option(&mut group, val, "--group=")?;
                    i += 1;
                    continue;
                }
                "-n" | "--history" => {
                    let v = next_value(args, &mut i, arg)?;
                    history = parse_usize(&v, arg)?;
                    continue;
                }
                _ if arg.starts_with("--history=") => {
                    history = parse_usize(&arg["--history=".len()..], "--history")?;
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    return Err(format!("unknown option '{arg}' for `chat`"));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(format!("unexpected argument '{arg}' for `chat`"));
        }
        target = Some(arg.clone());
        i += 1;
    }

    let target = match (group, target) {
        (Some(_), Some(_)) => {
            return Err("cannot combine --group with a positional target".into());
        }
        (Some(g), None) => ConversationTarget::Group(g),
        (None, Some(t)) => ConversationTarget::DirectOrId(t),
        (None, None) => {
            return Err(
                "missing target: usage `messenger chat <@user|conversation-id>` or `messenger chat --group <group>`"
                    .into(),
            );
        }
    };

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
            match arg.as_str() {
                "-g" | "--group" => {
                    let val = next_value(args, &mut i, arg)?;
                    set_group_option(&mut group, val, arg)?;
                    continue;
                }
                _ if arg.starts_with("--group=") => {
                    let val = arg["--group=".len()..].to_string();
                    set_group_option(&mut group, val, "--group=")?;
                    i += 1;
                    continue;
                }
                "--seq" => {
                    let v = next_value(args, &mut i, arg)?;
                    seq = Some(parse_i64(&v, arg)?);
                    continue;
                }
                _ if arg.starts_with("--seq=") => {
                    seq = Some(parse_i64(&arg["--seq=".len()..], "--seq")?);
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    return Err(format!("unknown option '{arg}' for `read`"));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(format!("unexpected argument '{arg}' for `read`"));
        }
        target = Some(arg.clone());
        i += 1;
    }

    let target = match (group, target) {
        (Some(_), Some(_)) => {
            return Err("cannot combine --group with a positional target".into());
        }
        (Some(g), None) => ConversationTarget::Group(g),
        (None, Some(t)) => ConversationTarget::DirectOrId(t),
        (None, None) => {
            return Err(
                "missing target: usage `messenger read <@user|conversation-id> [--seq N]` or `messenger read --group <group> [--seq N]`"
                    .into(),
            );
        }
    };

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
            match arg.as_str() {
                "--admin-token" => {
                    return Err(
                        "--admin-token is disabled because CLI arguments expose secrets in process listings and shell history; set ADMIN_TOKEN or pass --admin-token-stdin / --admin-token-file <PATH>"
                            .into(),
                    );
                }
                _ if arg.starts_with("--admin-token=") => {
                    return Err(
                        "--admin-token is disabled because CLI arguments expose secrets in process listings and shell history; set ADMIN_TOKEN or pass --admin-token-stdin / --admin-token-file <PATH>"
                            .into(),
                    );
                }
                "--admin-token-stdin" => {
                    if token_source.is_some() {
                        return Err(
                            "cannot combine --admin-token-stdin and --admin-token-file".into(),
                        );
                    }
                    token_source = Some(AdminTokenSource::Stdin);
                    i += 1;
                    continue;
                }
                "--admin-token-file" => {
                    if token_source.is_some() {
                        return Err(
                            "cannot combine --admin-token-stdin and --admin-token-file".into(),
                        );
                    }
                    let path = next_value(args, &mut i, arg)?;
                    if path.is_empty() {
                        return Err("missing file path for --admin-token-file".into());
                    }
                    token_source = Some(AdminTokenSource::File(PathBuf::from(path)));
                    continue;
                }
                _ if arg.starts_with("--admin-token-file=") => {
                    if token_source.is_some() {
                        return Err(
                            "cannot combine --admin-token-stdin and --admin-token-file".into(),
                        );
                    }
                    let path = &arg["--admin-token-file=".len()..];
                    if path.is_empty() {
                        return Err("missing file path for --admin-token-file=".into());
                    }
                    token_source = Some(AdminTokenSource::File(PathBuf::from(path)));
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') => {
                    return Err(format!(
                        "unknown option for `admin {sub}` (supported options: --admin-token-stdin, --admin-token-file <PATH>)"
                    ));
                }
                _ => {}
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
    raw.parse::<usize>()
        .map_err(|_| format!("invalid positive integer '{raw}' for {flag}"))
}

fn parse_i64(raw: &str, flag: &str) -> Result<i64, String> {
    let val = raw
        .parse::<i64>()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))?;
    if val < 0 {
        return Err(format!("{flag} must be non-negative"));
    }
    Ok(val)
}

pub fn help_text(topic: Option<&str>) -> String {
    match topic {
        Some("register") | Some("login") => "\
Usage: messenger register [OPTIONS] <username>
       messenger login [OPTIONS] <username>

Authenticate with a username and password (Argon2id-verified on the server).
Passwords and invite codes are never accepted as CLI arguments. By default,
reads MESSENGER_PASSWORD if set, or prompts interactively with hidden input.

For `register` on invite-only servers, supply the invite code via
MESSENGER_INVITE_CODE, --invite-code-file <PATH>, or the hidden interactive
prompt (automatically shown when /health reports registration_mode=invite_only).

Options:
      --password-stdin           Read password from standard input
      --password-file <PATH>     Read password from a regular file
      --invite-code-file <PATH>  Read registration invite code from a regular file (`register` only)

Examples:
  messenger register alice
  MESSENGER_INVITE_CODE=... messenger register alice
  messenger register alice --invite-code-file ~/.config/messenger/invite.txt
  messenger login alice --password-stdin < ~/.config/messenger/alice.pw
  messenger login alice --password-file ~/.config/messenger/alice.pw
"
        .to_string(),
        Some("group") => "\
Usage: messenger group <SUBCOMMAND> [ARGS]

Create and manage group conversations (up to 64 members). By default, newly
added members only see messages sent after they join; pass --share-history
on create or toggle it later with `history-visibility`.

Subcommands:
  create [--share-history] <name> <@u1> [@u2 ...]
                                      Create a new group with the given members
  list                                List your group conversations (alias: ls)
  members <group>                     List members and history visibility of a group
  add <group> <@username>             Add a member to a group (owner only)
  remove <group> <@username>          Remove a member from a group (owner only; alias: rm)
  rename <group> <new-name>           Rename a group (owner only)
  history-visibility <group> <on|off> Toggle pre-join history visibility for future joiners (owner only)
  leave <group>                       Leave a group (transfers ownership if you are the owner)

<group> accepts a group UUID or an exact/case-insensitive group name.

Examples:
  messenger group create \"Design\" @bob @carol
  messenger group create --share-history \"Design\" @bob @carol
  messenger group list
  messenger group members \"Design\"
  messenger group add \"Design\" @dave
  messenger group history-visibility \"Design\" on
  messenger group rename \"Design\" \"Product Design\"
  messenger group leave \"Product Design\"
"
        .to_string(),
        Some("send") => "\
Usage: messenger send [OPTIONS] <@username|user-id|conversation-id> [message...]
       messenger send --group <group> [OPTIONS] [message...]

Send a 1-1 direct message or group message, optionally attaching a lossless
image (PNG, JPEG, GIF, or WebP up to 10 MiB).

Without --image, omitting [message...] or passing `-` reads the message from
standard input. With --image, omitting [message...] sends the image without a
caption (pass `-` to read a caption from standard input).

Options:
  -g, --group <GROUP>   Send to a group conversation (by UUID or group name)
  -i, --image <PATH>    Attach an image file (verified byte-for-byte via SHA-256)

Examples:
  messenger send @bob \"Hello from the terminal!\"
  echo \"Piped note\" | messenger send @bob -
  messenger send @bob --image ./photo.png
  messenger send --group \"Design\" \"Kickoff at 2pm\"
  messenger send --group \"Design\" -i ./diagram.webp \"Architecture draft\"
"
        .to_string(),
        Some("download") | Some("dl") => "\
Usage: messenger download [OPTIONS] <attachment-id> <output-path>
       messenger download [OPTIONS] <attachment-id> -o <output-path>

Download an image attachment losslessly byte-for-byte, verify the X-Content-SHA256
response header against the received bytes, and save it to <output-path>.

Examples:
  messenger download 0195... ./saved.png
  messenger download 0195... -o ./saved.png
"
        .to_string(),
        Some("history") | Some("messages") | Some("log") => "\
Usage: messenger history [OPTIONS] <@username|conversation-id>
       messenger history --group <group> [OPTIONS]

Show message history for a direct or group conversation (ascending sequence
order) and advance your server-side read cursor to the newest displayed message.

Options:
  -g, --group <GROUP>   Show history for a group (by UUID or group name)
  -n, --limit <N>       Maximum messages to fetch (default: 50, max: 200)
      --before-seq <N>  Fetch messages with seq < N (alias: --before)
      --after-seq <N>   Fetch messages with seq > N (alias: --after)
"
        .to_string(),
        Some("read") => "\
Usage: messenger read [OPTIONS] <@username|conversation-id>
       messenger read --group <group> [OPTIONS]

Mark a conversation read up to --seq <N> (defaults to the conversation's latest
message) and synchronize unread state across all your connected surfaces.

Options:
  -g, --group <GROUP>   Target a group conversation (by UUID or group name)
      --seq <N>         Mark read through sequence number N
"
        .to_string(),
        Some("chat") => "\
Usage: messenger chat [OPTIONS] <@username|conversation-id>
       messenger chat --group <group> [OPTIONS]

Start an interactive real-time 1-1 or group terminal chat over WebSocket.

Options:
  -g, --group <GROUP>   Join a group conversation (by UUID or group name)
  -n, --history <N>     Recent messages to load on join (default: 20, 0 to skip)

In-chat slash commands:
  /history [N]          Load N older messages before the oldest shown
  /sync                 Fetch any new messages via HTTP
  /ping                 Send a WebSocket ping
  /help                 Show in-chat commands
  /quit, /exit          Leave the chat cleanly
"
        .to_string(),
        Some("logout") => "\
Usage: messenger logout [OPTIONS]

Revoke your active session(s) on the server.

Without flags, revokes only the current session and removes the local profile.
With --all, revokes all active sessions for your account; add --keep-current
to revoke every other session while keeping the current CLI profile signed in.

Options:
      --all             Revoke all active sessions for your account
      --keep-current    Keep the current session active (requires --all)

Examples:
  messenger logout
  messenger logout --all
  messenger logout --all --keep-current
"
        .to_string(),
        Some("sessions") | Some("session") => "\
Usage: messenger sessions
       messenger sessions list
       messenger sessions revoke <session_id>

Inspect active sessions for your account or revoke a specific session by ID.
Revoking your own current session also removes the local profile file.

Subcommands:
  list                  List active sessions (default; alias: ls)
  revoke <session_id>   Revoke a specific session UUID (alias: rm)

Examples:
  messenger sessions
  messenger --json sessions
  messenger sessions revoke 0195...
"
        .to_string(),
        Some("change-password") => "\
Usage: messenger change-password [OPTIONS]

Change your account password (Argon2id-verified on the server). Passwords are
never accepted as CLI arguments.

By default, rotates the current session token (atomically updating the 0600
local profile file) and revokes all other active sessions. Pass --logout-all
to revoke every session including the current one and remove the local profile.

Supply passwords interactively (hidden terminal prompt), via environment
variables (MESSENGER_CURRENT_PASSWORD / MESSENGER_NEW_PASSWORD), via
--password-stdin (line 1: current password, line 2: new password), or via
--current-password-file / --new-password-file <PATH>.

Options:
      --logout-all                    Revoke all sessions including current
      --password-stdin                Read current (line 1) and new (line 2) passwords from stdin
      --current-password-file <PATH>  Read current password from a regular file
      --new-password-file <PATH>      Read new password from a regular file

Examples:
  messenger change-password
  messenger change-password --logout-all
  printf '%s\\n%s\\n' \"$OLD\" \"$NEW\" | messenger change-password --password-stdin
"
        .to_string(),
        Some("admin") => "\
Usage: messenger [--server <URL>] admin <validation|audit> [--admin-token-stdin | --admin-token-file <PATH>]
       messenger [--server <URL>] admin revoke-sessions <user_id|@username> [--admin-token-stdin | --admin-token-file <PATH>]

Run administrative operations requiring ADMIN_TOKEN (from the environment by
default). Never falls back to user profile URLs; pass --server or
MESSENGER_SERVER_URL to target a non-default server.

Subcommands:
  validation                         Show live write/read parity stats and latencies
  audit                              Run a full 1-to-1 scan (exits with code 2 on drift)
  revoke-sessions <id|@username>     Revoke all sessions & disconnect WebSockets for a user

Options:
      --admin-token-stdin        Read ADMIN_TOKEN from standard input
      --admin-token-file <PATH>  Read ADMIN_TOKEN from a file
"
        .to_string(),
        _ => format!(
            "\
messenger — Rust CLI client for messenger-server

Usage:
  messenger [GLOBAL OPTIONS] <COMMAND> [ARGS]

Global Options:
  -s, --server <URL>      Server base URL (env: MESSENGER_SERVER_URL, default: {DEFAULT_SERVER_URL})
  -p, --profile <NAME>    Session profile name (env: MESSENGER_PROFILE, default: {DEFAULT_PROFILE})
      --config-dir <DIR>  Session config directory (env: MESSENGER_CONFIG_DIR)
      --ca-cert <PATH>    PEM CA bundle for self-signed/private TLS servers (env: MESSENGER_CA_CERT)
      --json              Emit machine-readable JSON output
  -h, --help              Print help
  -V, --version           Print version

Commands:
  health                        Check server /health status
  register <username>           Create a new password-protected account and save session
  login <username>              Sign in with username & password and save session
  logout [--all]                Revoke current or all sessions (with optional --keep-current)
  change-password               Change account password and rotate or revoke sessions
  sessions [revoke <id>]        List active sessions or revoke a specific session
  whoami                        Show the authenticated user and active profile
  users                         List registered users
  chats                         List your conversations (1-1 & groups) with unread counts
  group <subcommand>            Create and manage group conversations
  send <target> [msg...]        Send a 1-1 or --group message (supports -i/--image or stdin)
  download <att-id> <out-path>  Download and SHA-256-verify an image attachment
  history <target>              Show 1-1 or --group history (aliases: messages, log)
  read <target>                 Mark a 1-1 or --group conversation read across surfaces
  chat <target>                 Open an interactive live 1-1 or --group WebSocket chat
  watch                         Stream all live WebSocket events (NDJSON with --json)
  admin <subcommand>            Run `validation`, `audit`, or `revoke-sessions <target>`

Examples:
  messenger register alice
  messenger --profile bob register bob --password-stdin
  messenger sessions
  messenger logout --all --keep-current
  messenger change-password
  messenger send @bob \"Hey Bob!\"
  messenger group create \"Design\" @bob @carol
  messenger send --group \"Design\" --image ./photo.png \"Check this out\"
  messenger --profile bob chat --group \"Design\"
  ADMIN_TOKEN=... messenger admin audit
  ADMIN_TOKEN=... messenger admin revoke-sessions @bob
"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_options_before_and_after_subcommand() {
        let parsed = parse_args([
            "--server",
            "http://localhost:9000",
            "--ca-cert",
            "/tmp/ca.pem",
            "send",
            "--profile=alice",
            "--json",
            "@bob",
            "hello",
            "world",
        ])
        .unwrap();

        assert_eq!(
            parsed.global.server.as_deref(),
            Some("http://localhost:9000")
        );
        assert_eq!(parsed.global.profile.as_deref(), Some("alice"));
        assert_eq!(
            parsed.global.ca_cert.as_deref(),
            Some(std::path::Path::new("/tmp/ca.pem"))
        );
        assert!(parsed.global.json);
        assert_eq!(
            parsed.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: Some("hello world".into()),
                image: None,
                read_stdin: false,
            }
        );
    }

    #[test]
    fn parses_auth_password_sources_and_rejects_argv_password() {
        let reg_default = parse_args(["register", "alice"]).unwrap();
        assert_eq!(
            reg_default.command,
            Command::Register {
                username: "alice".into(),
                password_source: PasswordSource::EnvOrPrompt,
                invite_code_source: InviteCodeSource::EnvOrPrompt,
            }
        );

        let reg_stdin = parse_args(["register", "alice", "--password-stdin"]).unwrap();
        assert_eq!(
            reg_stdin.command,
            Command::Register {
                username: "alice".into(),
                password_source: PasswordSource::Stdin,
                invite_code_source: InviteCodeSource::EnvOrPrompt,
            }
        );

        let reg_invite_file = parse_args([
            "register",
            "alice",
            "--invite-code-file",
            "/tmp/invite.txt",
        ])
        .unwrap();
        assert_eq!(
            reg_invite_file.command,
            Command::Register {
                username: "alice".into(),
                password_source: PasswordSource::EnvOrPrompt,
                invite_code_source: InviteCodeSource::File(PathBuf::from("/tmp/invite.txt")),
            }
        );

        let reg_invite_eq = parse_args([
            "register",
            "--invite-code-file=/tmp/invite.txt",
            "--password-file=/tmp/pw",
            "alice",
        ])
        .unwrap();
        assert_eq!(
            reg_invite_eq.command,
            Command::Register {
                username: "alice".into(),
                password_source: PasswordSource::File(PathBuf::from("/tmp/pw")),
                invite_code_source: InviteCodeSource::File(PathBuf::from("/tmp/invite.txt")),
            }
        );

        let login_file =
            parse_args(["login", "--password-file", "/tmp/pw", "alice"]).unwrap();
        assert_eq!(
            login_file.command,
            Command::Login {
                username: "alice".into(),
                password_source: PasswordSource::File(PathBuf::from("/tmp/pw")),
            }
        );

        assert!(parse_args(["register", "alice", "--password", "secret123"]).is_err());
        assert!(parse_args(["login", "alice", "--password=secret123"]).is_err());
        assert!(parse_args(["login", "alice", "-P", "secret123"]).is_err());
        let invite_argv_err =
            parse_args(["register", "alice", "--invite-code", "super-secret-inv"]).unwrap_err();
        assert!(!invite_argv_err.contains("super-secret-inv"));
        let invite_eq_err =
            parse_args(["register", "alice", "--invite-code=super-secret-inv"]).unwrap_err();
        assert!(!invite_eq_err.contains("super-secret-inv"));
        assert!(parse_args(["register", "alice", "--invite-code-file="]).is_err());
        assert!(
            parse_args([
                "register",
                "alice",
                "--invite-code-file",
                "/tmp/a",
                "--invite-code-file",
                "/tmp/b"
            ])
            .is_err()
        );
        assert!(parse_args(["login", "alice", "--invite-code-file", "/tmp/inv"]).is_err());
        let unknown_flag_err = parse_args(["login", "alice", "-Psecret123"]).unwrap_err();
        assert!(!unknown_flag_err.contains("secret123"));
        let unknown_long_err = parse_args(["login", "alice", "--pass=secret123"]).unwrap_err();
        assert!(!unknown_long_err.contains("secret123"));
        assert!(
            parse_args([
                "login",
                "alice",
                "--password-stdin",
                "--password-file=/tmp/pw"
            ])
            .is_err()
        );
    }

    #[test]
    fn preserves_flags_after_double_dash_in_send() {
        let parsed =
            parse_args(["send", "@bob", "--", "--json", "-p", "--image", "literal"]).unwrap();
        assert!(!parsed.global.json);
        assert_eq!(
            parsed.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: Some("--json -p --image literal".into()),
                image: None,
                read_stdin: false,
            }
        );
    }

    #[test]
    fn parses_history_cursors_and_rejects_both() {
        let ok = parse_args(["history", "@bob", "--limit", "25", "--before-seq=10"]).unwrap();
        assert_eq!(
            ok.command,
            Command::History {
                target: ConversationTarget::DirectOrId("@bob".into()),
                limit: Some(25),
                before_seq: Some(10),
                after_seq: None,
            }
        );

        let before_alias = parse_args(["history", "--group", "Team", "--before", "7"]).unwrap();
        assert_eq!(
            before_alias.command,
            Command::History {
                target: ConversationTarget::Group("Team".into()),
                limit: None,
                before_seq: Some(7),
                after_seq: None,
            }
        );

        let err = parse_args(["history", "@bob", "--before-seq", "10", "--after-seq", "2"])
            .unwrap_err();
        assert!(err.contains("cannot combine"));
    }

    #[test]
    fn parses_admin_commands_and_rejects_argv_token() {
        let audit_env = parse_args(["admin", "audit"]).unwrap();
        assert_eq!(
            audit_env.command,
            Command::AdminAudit {
                token_source: AdminTokenSource::Env,
            }
        );

        let audit_stdin = parse_args(["admin", "audit", "--admin-token-stdin"]).unwrap();
        assert_eq!(
            audit_stdin.command,
            Command::AdminAudit {
                token_source: AdminTokenSource::Stdin,
            }
        );

        let audit_file =
            parse_args(["admin", "validation", "--admin-token-file", "/tmp/tok"]).unwrap();
        assert_eq!(
            audit_file.command,
            Command::AdminValidation {
                token_source: AdminTokenSource::File(PathBuf::from("/tmp/tok")),
            }
        );

        assert!(parse_args(["admin", "audit", "--admin-token", "secret"]).is_err());
        assert!(parse_args(["admin", "audit", "--admin-token=secret"]).is_err());
        let extra_arg_err = parse_args(["admin", "audit", "super-secret-admin-tok"]).unwrap_err();
        assert!(!extra_arg_err.contains("super-secret-admin-tok"));
    }

    #[test]
    fn parses_send_with_image_flag_and_download() {
        let send_img_caption =
            parse_args(["send", "@bob", "--image", "/tmp/pic.png", "nice", "shot"]).unwrap();
        assert_eq!(
            send_img_caption.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: Some("nice shot".into()),
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: false,
            }
        );

        let send_img_only = parse_args(["send", "-i", "/tmp/pic.png", "@bob"]).unwrap();
        assert_eq!(
            send_img_only.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: None,
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: false,
            }
        );

        let send_img_stdin = parse_args(["send", "@bob", "--image=/tmp/pic.png", "-"]).unwrap();
        assert_eq!(
            send_img_stdin.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: None,
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: true,
            }
        );

        let send_text_stdin = parse_args(["send", "@bob"]).unwrap();
        assert_eq!(
            send_text_stdin.command,
            Command::Send {
                target: ConversationTarget::DirectOrId("@bob".into()),
                body: None,
                image: None,
                read_stdin: true,
            }
        );

        assert!(parse_args(["send", "@bob", "-i", "/tmp/a.png", "--image", "/tmp/b.png"]).is_err());
        assert!(parse_args(["send", "@bob", "--image="]).is_err());
        assert!(parse_args(["send-image", "@bob", "/tmp/a.png"]).is_err());

        let dl_pos = parse_args(["download", "att-123", "/tmp/out.png"]).unwrap();
        assert_eq!(
            dl_pos.command,
            Command::Download {
                attachment_id: "att-123".into(),
                output: PathBuf::from("/tmp/out.png"),
            }
        );

        let dl_flag = parse_args(["dl", "att-123", "-o", "/tmp/out2.png"]).unwrap();
        assert_eq!(
            dl_flag.command,
            Command::Download {
                attachment_id: "att-123".into(),
                output: PathBuf::from("/tmp/out2.png"),
            }
        );

        assert!(parse_args(["download", "att-123", "/tmp/a.png", "-o", "/tmp/b.png"]).is_err());
    }

    #[test]
    fn parses_group_subcommands_and_group_flags() {
        assert_eq!(
            parse_args(["group", "create", "Design", "@bob", "carol"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Create {
                name: "Design".into(),
                members: vec!["@bob".into(), "carol".into()],
                share_history: false,
            })
        );
        assert_eq!(
            parse_args([
                "group",
                "create",
                "--share-history",
                "Design",
                "@bob",
                "carol"
            ])
            .unwrap()
            .command,
            Command::Group(GroupCommand::Create {
                name: "Design".into(),
                members: vec!["@bob".into(), "carol".into()],
                share_history: true,
            })
        );
        assert_eq!(
            parse_args(["group", "create", "Design", "@bob", "--share-history"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Create {
                name: "Design".into(),
                members: vec!["@bob".into()],
                share_history: true,
            })
        );
        assert_eq!(
            parse_args(["group", "list"]).unwrap().command,
            Command::Group(GroupCommand::List)
        );
        assert_eq!(
            parse_args(["group", "members", "Design"]).unwrap().command,
            Command::Group(GroupCommand::Members {
                group: "Design".into(),
            })
        );
        assert_eq!(
            parse_args(["group", "add", "Design", "@dave"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Add {
                group: "Design".into(),
                user: "@dave".into(),
            })
        );
        assert_eq!(
            parse_args(["group", "remove", "Design", "@dave"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Remove {
                group: "Design".into(),
                user: "@dave".into(),
            })
        );
        assert_eq!(
            parse_args(["group", "rename", "Design", "Product Design"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Rename {
                group: "Design".into(),
                new_name: "Product Design".into(),
            })
        );
        assert_eq!(
            parse_args(["group", "history-visibility", "Design", "on"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::HistoryVisibility {
                group: "Design".into(),
                share_history: true,
            })
        );
        assert_eq!(
            parse_args(["group", "history-visibility", "Design", "OFF"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::HistoryVisibility {
                group: "Design".into(),
                share_history: false,
            })
        );
        assert!(parse_args(["group", "history-visibility", "Design", "maybe"]).is_err());
        assert!(parse_args(["group", "history-visibility", "Design"]).is_err());
        assert_eq!(
            parse_args(["group", "leave", "Product Design"])
                .unwrap()
                .command,
            Command::Group(GroupCommand::Leave {
                group: "Product Design".into(),
            })
        );

        assert!(parse_args(["group"]).is_err());
        assert!(parse_args(["group", "create", "OnlyName"]).is_err());
        assert!(parse_args(["group", "list", "extra"]).is_err());
        assert!(parse_args(["group", "unknown"]).is_err());

        // `send --group` supports text, image-only, image+text, and stdin
        assert_eq!(
            parse_args(["send", "--group", "Design", "hello", "team"])
                .unwrap()
                .command,
            Command::Send {
                target: ConversationTarget::Group("Design".into()),
                body: Some("hello team".into()),
                image: None,
                read_stdin: false,
            }
        );
        assert_eq!(
            parse_args(["send", "--group=Design", "--image", "/tmp/pic.png"])
                .unwrap()
                .command,
            Command::Send {
                target: ConversationTarget::Group("Design".into()),
                body: None,
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: false,
            }
        );
        assert_eq!(
            parse_args(["send", "-g", "Design"]).unwrap().command,
            Command::Send {
                target: ConversationTarget::Group("Design".into()),
                body: None,
                image: None,
                read_stdin: true,
            }
        );

        // Mutual exclusivity on history / chat / read
        assert!(parse_args(["history", "--group", "Design", "@bob"]).is_err());
        assert!(parse_args(["chat", "--group", "Design", "@bob"]).is_err());
        assert!(parse_args(["read", "--group", "Design", "@bob"]).is_err());
        assert!(parse_args(["send", "--group", "A", "--group", "B", "hi"]).is_err());
        assert!(parse_args(["send", "--group="]).is_err());

        assert_eq!(
            parse_args(["chat", "--group", "Design", "-n", "10"])
                .unwrap()
                .command,
            Command::Chat {
                target: ConversationTarget::Group("Design".into()),
                history: 10,
            }
        );
        assert_eq!(
            parse_args(["read", "--group", "Design", "--seq", "4"])
                .unwrap()
                .command,
            Command::Read {
                target: ConversationTarget::Group("Design".into()),
                seq: Some(4),
            }
        );
    }

    #[test]
    fn supports_subcommand_help() {
        let parsed = parse_args(["chat", "--help"]).unwrap();
        assert_eq!(parsed.command, Command::Help(Some("chat".into())));
        let group_help = parse_args(["group", "--help"]).unwrap();
        assert_eq!(group_help.command, Command::Help(Some("group".into())));
        let sessions_help = parse_args(["sessions", "--help"]).unwrap();
        assert_eq!(sessions_help.command, Command::Help(Some("sessions".into())));
        let cp_help = parse_args(["change-password", "--help"]).unwrap();
        assert_eq!(
            cp_help.command,
            Command::Help(Some("change-password".into()))
        );
    }

    #[test]
    fn parses_sessions_and_logout_flags() {
        assert_eq!(
            parse_args(["sessions"]).unwrap().command,
            Command::Sessions(SessionsCommand::List)
        );
        assert_eq!(
            parse_args(["sessions", "list"]).unwrap().command,
            Command::Sessions(SessionsCommand::List)
        );
        assert_eq!(
            parse_args(["sessions", "ls"]).unwrap().command,
            Command::Sessions(SessionsCommand::List)
        );
        assert_eq!(
            parse_args(["sessions", "revoke", "sess-123"])
                .unwrap()
                .command,
            Command::Sessions(SessionsCommand::Revoke {
                session_id: "sess-123".into(),
            })
        );
        assert!(parse_args(["sessions", "revoke"]).is_err());
        assert!(parse_args(["sessions", "revoke", "a", "b"]).is_err());
        assert!(parse_args(["sessions", "list", "extra"]).is_err());
        assert!(parse_args(["sessions", "unknown"]).is_err());

        assert_eq!(
            parse_args(["logout"]).unwrap().command,
            Command::Logout {
                all: false,
                keep_current: false,
            }
        );
        assert_eq!(
            parse_args(["logout", "--all"]).unwrap().command,
            Command::Logout {
                all: true,
                keep_current: false,
            }
        );
        assert_eq!(
            parse_args(["logout", "--all", "--keep-current"])
                .unwrap()
                .command,
            Command::Logout {
                all: true,
                keep_current: true,
            }
        );
        assert_eq!(
            parse_args(["logout", "--keep-current", "--all"])
                .unwrap()
                .command,
            Command::Logout {
                all: true,
                keep_current: true,
            }
        );
        assert!(parse_args(["logout", "--keep-current"]).is_err());
        assert!(parse_args(["logout", "extra"]).is_err());
    }

    #[test]
    fn parses_change_password_and_rejects_argv_secrets() {
        assert_eq!(
            parse_args(["change-password"]).unwrap().command,
            Command::ChangePassword {
                password_source: ChangePasswordSource::Separate {
                    current_file: None,
                    new_file: None,
                },
                logout_all: false,
            }
        );
        assert_eq!(
            parse_args(["change-password", "--logout-all", "--password-stdin"])
                .unwrap()
                .command,
            Command::ChangePassword {
                password_source: ChangePasswordSource::Stdin,
                logout_all: true,
            }
        );
        assert_eq!(
            parse_args([
                "change-password",
                "--current-password-file",
                "/tmp/cur.pw",
                "--new-password-file=/tmp/new.pw",
            ])
            .unwrap()
            .command,
            Command::ChangePassword {
                password_source: ChangePasswordSource::Separate {
                    current_file: Some(PathBuf::from("/tmp/cur.pw")),
                    new_file: Some(PathBuf::from("/tmp/new.pw")),
                },
                logout_all: false,
            }
        );

        // Secret-bearing CLI arguments must always be rejected without echoing secrets.
        for bad in [
            vec!["change-password", "--password", "super-secret-pw"],
            vec!["change-password", "--password=super-secret-pw"],
            vec!["change-password", "-P", "super-secret-pw"],
            vec!["change-password", "--current-password", "super-secret-pw"],
            vec!["change-password", "--current-password=super-secret-pw"],
            vec!["change-password", "--new-password", "super-secret-pw"],
            vec!["change-password", "--new-password=super-secret-pw"],
            vec!["change-password", "super-secret-pw"],
            vec!["change-password", "--unknown=super-secret-pw"],
        ] {
            let err = parse_args(bad).unwrap_err();
            assert!(!err.contains("super-secret-pw"), "leaked secret in: {err}");
        }

        assert!(
            parse_args([
                "change-password",
                "--password-stdin",
                "--current-password-file",
                "/tmp/cur"
            ])
            .is_err()
        );
        assert!(
            parse_args([
                "change-password",
                "--new-password-file=/tmp/new",
                "--password-stdin"
            ])
            .is_err()
        );
        assert!(parse_args(["change-password", "--current-password-file="]).is_err());
        assert!(parse_args(["change-password", "--new-password-file="]).is_err());
    }

    #[test]
    fn parses_admin_revoke_sessions_and_rejects_argv_token() {
        assert_eq!(
            parse_args(["admin", "revoke-sessions", "@alice"])
                .unwrap()
                .command,
            Command::AdminRevokeSessions {
                target: "@alice".into(),
                token_source: AdminTokenSource::Env,
            }
        );
        assert_eq!(
            parse_args([
                "admin",
                "revoke-sessions",
                "--admin-token-stdin",
                "alice"
            ])
            .unwrap()
            .command,
            Command::AdminRevokeSessions {
                target: "alice".into(),
                token_source: AdminTokenSource::Stdin,
            }
        );
        assert_eq!(
            parse_args([
                "admin",
                "revoke-sessions",
                "01950000-0000-7000-8000-000000000001",
                "--admin-token-file=/tmp/admin.tok"
            ])
            .unwrap()
            .command,
            Command::AdminRevokeSessions {
                target: "01950000-0000-7000-8000-000000000001".into(),
                token_source: AdminTokenSource::File(PathBuf::from("/tmp/admin.tok")),
            }
        );

        assert!(parse_args(["admin", "revoke-sessions"]).is_err());
        let extra = parse_args([
            "admin",
            "revoke-sessions",
            "@alice",
            "leaked-admin-token-value",
        ])
        .unwrap_err();
        assert!(!extra.contains("leaked-admin-token-value"));

        let flag = parse_args([
            "admin",
            "revoke-sessions",
            "@alice",
            "--admin-token=leaked-admin-token-value",
        ])
        .unwrap_err();
        assert!(!flag.contains("leaked-admin-token-value"));
    }
}
