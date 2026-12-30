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
