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
pub enum Command {
    Help(Option<String>),
    Version,
    Health,
    Register {
        username: String,
        password_source: PasswordSource,
    },
    Login {
        username: String,
        password_source: PasswordSource,
    },
    Logout,
    Whoami,
    Users,
    Chats,
    Send {
        target: String,
        body: Option<String>,
        image: Option<PathBuf>,
        read_stdin: bool,
    },
    Download {
        attachment_id: String,
        output: PathBuf,
    },
    History {
        target: String,
        limit: Option<usize>,
        before_seq: Option<i64>,
        after_seq: Option<i64>,
    },
    Chat {
        target: String,
        history: usize,
    },
    Read {
        target: String,
        seq: Option<i64>,
    },
    Watch,
    AdminValidation {
        token_source: AdminTokenSource,
    },
    AdminAudit {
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
            let (username, password_source) = parse_auth("register", sub_args)?;
            Command::Register {
                username,
                password_source,
            }
        }
        "login" => {
            let (username, password_source) = parse_auth("login", sub_args)?;
            Command::Login {
                username,
                password_source,
            }
        }
        "logout" => {
            ensure_no_args("logout", sub_args)?;
            Command::Logout
        }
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

fn parse_auth(cmd: &str, args: &[String]) -> Result<(String, PasswordSource), String> {
    let mut positional = Vec::new();
    let mut password_source: Option<PasswordSource> = None;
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
                _ if arg.starts_with('-') => {
                    return Err(format!(
                        "unknown option for `{cmd}` (supported options: --password-stdin, --password-file <PATH>)"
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
            "unexpected extra argument for `{cmd}` (pass passwords via interactive prompt, --password-stdin, or --password-file — never as a CLI argument)"
        ));
    }
    Ok((
        positional.remove(0),
        password_source.unwrap_or(PasswordSource::EnvOrPrompt),
    ))
}

fn parse_send(args: &[String]) -> Result<Command, String> {
    let mut positional = Vec::new();
    let mut image: Option<PathBuf> = None;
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

    if positional.is_empty() {
        return Err(
            "missing target: usage `messenger send [--image <path>] <@user|uuid> [message...]`"
                .into(),
        );
    }

    let target = positional.remove(0);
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
                "-n" | "--limit" => {
                    let v = next_value(args, &mut i, arg)?;
                    limit = Some(parse_usize(&v, arg)?);
                    continue;
                }
                "--before-seq" => {
                    let v = next_value(args, &mut i, arg)?;
                    before_seq = Some(parse_i64(&v, arg)?);
                    continue;
                }
                "--after-seq" => {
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
                _ if arg.starts_with("--after-seq=") => {
                    after_seq = Some(parse_i64(&arg["--after-seq=".len()..], "--after-seq")?);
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

    let target = target.ok_or_else(|| {
        "missing target: usage `messenger history <@user|conversation-id> [--limit N]`".to_string()
    })?;

    Ok(Command::History {
        target,
        limit,
        before_seq,
        after_seq,
    })
}

fn parse_chat(args: &[String]) -> Result<Command, String> {
    let mut target: Option<String> = None;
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

    let target = target
        .ok_or_else(|| "missing target: usage `messenger chat <@user|conversation-id>`".to_string())?;

    Ok(Command::Chat { target, history })
}

fn parse_read(args: &[String]) -> Result<Command, String> {
    let mut target: Option<String> = None;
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

    let target = target.ok_or_else(|| {
        "missing target: usage `messenger read <@user|conversation-id> [--seq N]`".to_string()
    })?;

    Ok(Command::Read { target, seq })
}

fn parse_admin(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "missing admin subcommand: expected `validation` or `audit`. Run `messenger help admin`."
                .into(),
        );
    };

    let mut token_source: Option<AdminTokenSource> = None;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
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
                    return Err("cannot combine --admin-token-stdin and --admin-token-file".into());
                }
                token_source = Some(AdminTokenSource::Stdin);
                i += 1;
            }
            "--admin-token-file" => {
                if token_source.is_some() {
                    return Err("cannot combine --admin-token-stdin and --admin-token-file".into());
                }
                let path = next_value(args, &mut i, arg)?;
                token_source = Some(AdminTokenSource::File(PathBuf::from(path)));
            }
            _ if arg.starts_with("--admin-token-file=") => {
                if token_source.is_some() {
                    return Err("cannot combine --admin-token-stdin and --admin-token-file".into());
                }
                token_source = Some(AdminTokenSource::File(PathBuf::from(
                    &arg["--admin-token-file=".len()..],
                )));
                i += 1;
            }
            _ => {
                return Err(format!(
                    "unexpected argument for `admin {sub}` (set ADMIN_TOKEN or pass --admin-token-stdin / --admin-token-file <PATH>)"
                ));
            }
        }
    }

    let token_source = token_source.unwrap_or(AdminTokenSource::Env);
    match sub {
        "validation" | "stats" => Ok(Command::AdminValidation { token_source }),
        "audit" => Ok(Command::AdminAudit { token_source }),
        other => Err(format!(
            "unknown admin subcommand '{other}' (expected `validation` or `audit`)"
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
Passwords are never accepted as CLI arguments. By default, reads
MESSENGER_PASSWORD if set, or prompts interactively with hidden input.

Options:
      --password-stdin        Read password from standard input
      --password-file <PATH>  Read password from a regular file

Examples:
  messenger register alice
  messenger login alice --password-stdin < ~/.config/messenger/alice.pw
  messenger login alice --password-file ~/.config/messenger/alice.pw
"
        .to_string(),
        Some("send") => "\
Usage: messenger send [OPTIONS] <@username|user-id|conversation-id> [message...]

Send a 1-1 direct message, optionally attaching a lossless image (PNG, JPEG,
GIF, or WebP up to 10 MiB).

Without --image, omitting [message...] or passing `-` reads the message from
standard input. With --image, omitting [message...] sends the image without a
caption (pass `-` to read a caption from standard input).

Options:
  -i, --image <PATH>    Attach an image file (verified byte-for-byte via SHA-256)

Examples:
  messenger send @bob \"Hello from the terminal!\"
  echo \"Piped note\" | messenger send @bob -
  messenger send @bob --image ./photo.png
  messenger send @bob -i ./diagram.webp \"Architecture draft\"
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

Show message history for a direct conversation (ascending sequence order) and
advance your server-side read cursor to the newest displayed message.

Options:
  -n, --limit <N>       Maximum messages to fetch (default: 50, max: 200)
      --before-seq <N>  Fetch messages with seq < N (walk backwards)
      --after-seq <N>   Fetch messages with seq > N (walk forwards)
"
        .to_string(),
        Some("read") => "\
Usage: messenger read [OPTIONS] <@username|conversation-id>

Mark a conversation read up to --seq <N> (defaults to the conversation's latest
message) and synchronize unread state across all your connected surfaces.
"
        .to_string(),
        Some("chat") => "\
Usage: messenger chat [OPTIONS] <@username|conversation-id>

Start an interactive real-time 1-1 terminal chat over WebSocket.

Options:
  -n, --history <N>     Recent messages to load on join (default: 20, 0 to skip)

In-chat slash commands:
  /history [N]          Load N older messages before the oldest shown
  /sync                 Fetch any new messages via HTTP
  /ping                 Send a WebSocket ping
  /help                 Show in-chat commands
  /quit, /exit          Leave the chat cleanly
"
        .to_string(),
        Some("admin") => "\
Usage: messenger [--server <URL>] admin <validation|audit> [--admin-token-stdin | --admin-token-file <PATH>]

Inspect PostgreSQL <-> db-engine mirrored storage telemetry or run a full
1-to-1 parity audit. Reads ADMIN_TOKEN from the environment by default.
Never falls back to user profile URLs; pass --server or MESSENGER_SERVER_URL
to target a non-default server.

Subcommands:
  validation            Show live write/read parity stats and latencies
  audit                 Run a full 1-to-1 scan (exits with code 2 on drift)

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
  logout                        Revoke the current session and remove local token
  whoami                        Show the authenticated user and active profile
  users                         List registered users
  chats                         List your conversations with unread counts & previews
  send <target> [msg...]        Send a 1-1 message (supports -i/--image <file> or stdin)
  download <att-id> <out-path>  Download and SHA-256-verify an image attachment
  history <target>              Show conversation history (aliases: messages, log)
  read <target>                 Mark a conversation read across all connected surfaces
  chat <target>                 Open an interactive live 1-1 WebSocket chat
  watch                         Stream all live WebSocket events (NDJSON with --json)
  admin <subcommand>            Run storage parity `validation` or `audit`

Examples:
  messenger register alice
  messenger --profile bob register bob --password-stdin
  messenger send @bob \"Hey Bob!\"
  messenger send @bob --image ./photo.png \"Check this out\"
  messenger --profile bob chat @alice
  ADMIN_TOKEN=... messenger admin audit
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
                target: "@bob".into(),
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
            }
        );

        let reg_stdin = parse_args(["register", "alice", "--password-stdin"]).unwrap();
        assert_eq!(
            reg_stdin.command,
            Command::Register {
                username: "alice".into(),
                password_source: PasswordSource::Stdin,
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
                target: "@bob".into(),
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
                target: "@bob".into(),
                limit: Some(25),
                before_seq: Some(10),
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
                target: "@bob".into(),
                body: Some("nice shot".into()),
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: false,
            }
        );

        let send_img_only = parse_args(["send", "-i", "/tmp/pic.png", "@bob"]).unwrap();
        assert_eq!(
            send_img_only.command,
            Command::Send {
                target: "@bob".into(),
                body: None,
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: false,
            }
        );

        let send_img_stdin = parse_args(["send", "@bob", "--image=/tmp/pic.png", "-"]).unwrap();
        assert_eq!(
            send_img_stdin.command,
            Command::Send {
                target: "@bob".into(),
                body: None,
                image: Some(PathBuf::from("/tmp/pic.png")),
                read_stdin: true,
            }
        );

        let send_text_stdin = parse_args(["send", "@bob"]).unwrap();
        assert_eq!(
            send_text_stdin.command,
            Command::Send {
                target: "@bob".into(),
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
    fn supports_subcommand_help() {
        let parsed = parse_args(["chat", "--help"]).unwrap();
        assert_eq!(parsed.command, Command::Help(Some("chat".into())));
    }
}
