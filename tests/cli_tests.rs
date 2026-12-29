//! End-to-end tests for the `messenger` CLI binary against a live server backed by
//! PostgreSQL and mirrored `db-engine` storage.

use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinHandle;
use uuid::Uuid;

use messenger_server::routes::{AppState, build_router};
use messenger_server::storage::custom_db::CustomDbStore;
use messenger_server::storage::mirrored::MirroredStore;
use messenger_server::storage::postgres::PostgresStore;

const ADMIN_TOKEN: &str = "cli-test-admin-secret-0123456789";
const TEST_PASSWORD: &str = "cli-test-password-123";

fn base_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| {
            panic!(
                "CLI integration tests require PostgreSQL: set TEST_DATABASE_URL or DATABASE_URL \
                 (e.g. postgres://messenger:messenger_dev_password@localhost:5432/messenger)"
            )
        })
}

fn replace_db_name(url: &str, new_db: &str) -> String {
    let (without_query, query) = match url.split_once('?') {
        Some((base, q)) => (base, Some(q)),
        None => (url, None),
    };
    let (prefix, _) = without_query
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /<database>");
    match query {
        Some(q) => format!("{prefix}/{new_db}?{q}"),
        None => format!("{prefix}/{new_db}"),
    }
}

struct DbGuard {
    admin_url: String,
    db_name: String,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        let cleanup = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("cleanup runtime");
            rt.block_on(async move {
                if let Ok(pool) = PgPoolOptions::new()
                    .max_connections(1)
                    .connect(&admin_url)
                    .await
                {
                    let _ = sqlx::query(&format!(
                        r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#
                    ))
                    .execute(&pool)
                    .await;
                    pool.close().await;
                }
            });
        });
        let _ = cleanup.join();
    }
}

struct CliTestServer {
    base_url: String,
    config_dir: TempDir,
    server_task: JoinHandle<()>,
    _db_tempdir: TempDir,
    _db_guard: DbGuard,
}

impl CliTestServer {
    async fn start() -> Self {
        Self::start_with_state(|state| state).await
    }

    async fn start_with_state<F>(configure: F) -> Self
    where
        F: FnOnce(AppState) -> AppState,
    {
        let base = base_database_url();
        let admin_url = replace_db_name(&base, "postgres");
        let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());

        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&admin_url)
            .await
            .expect("connect to postgres admin database");
        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin_pool)
            .await
            .expect("create isolated test database");
        admin_pool.close().await;

        let db_guard = DbGuard {
            admin_url,
            db_name: db_name.clone(),
        };
        let db_url = replace_db_name(&base, &db_name);

        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&db_url)
            .await
            .expect("connect test postgres");
        let pg = PostgresStore::new(pool);
        pg.migrate().await.expect("run migrations");

        let db_tempdir = TempDir::new().expect("create custom db tempdir");
        let custom_path = db_tempdir.path().join("cli_test.db");
        let custom = CustomDbStore::open(&custom_path).expect("open custom db");
        let store = MirroredStore::new(pg, custom, 100);
        let state = configure(AppState::with_admin_token(
            store,
            Some(ADMIN_TOKEN.to_string()),
        ));
        let app = build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            config_dir: TempDir::new().expect("create cli config tempdir"),
            server_task,
            _db_tempdir: db_tempdir,
            _db_guard: db_guard,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_messenger"));
        cmd.arg("--config-dir").arg(self.config_dir.path());
        cmd.env_remove("MESSENGER_SERVER_URL");
        cmd.env_remove("MESSENGER_PROFILE");
        cmd.env_remove("MESSENGER_CA_CERT");
        cmd.env_remove("MESSENGER_INVITE_CODE");
        cmd.env_remove("MESSENGER_CURRENT_PASSWORD");
        cmd.env_remove("MESSENGER_NEW_PASSWORD");
        cmd.env_remove("ADMIN_TOKEN");
        cmd.env("MESSENGER_PASSWORD", TEST_PASSWORD);
        cmd
    }

    async fn run_ok(&self, args: &[&str]) -> String {
        let output = self
            .cmd()
            .args(args)
            .output()
            .await
            .expect("spawn messenger binary");
        assert!(
            output.status.success(),
            "command {:?} failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            args,
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 stdout")
    }

    async fn run_json(&self, args: &[&str]) -> Value {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("--json");
        full.extend_from_slice(args);
        let stdout = self.run_ok(&full).await;
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("invalid JSON from {:?}: {e}\noutput:\n{stdout}", args))
    }
}

impl Drop for CliTestServer {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

#[tokio::test]
async fn cli_end_to_end_rest_profiles_and_admin_parity() {
    let srv = CliTestServer::start().await;

    // 1. Health check
    let health = srv.run_json(&["--server", &srv.base_url, "health"]).await;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["postgres"], "connected");

    // 2. Register two independent profiles against this server
    let alice_reg = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "register",
            "alice",
        ])
        .await;
    assert_eq!(alice_reg["user"]["username"], "alice");

    let bob_reg = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "--profile",
            "bob",
            "register",
            "bob",
        ])
        .await;
    assert_eq!(bob_reg["user"]["username"], "bob");

    // Verify 0600 permissions on saved session file (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let session_path = srv.config_dir.path().join("sessions").join("alice.json");
        let mode = std::fs::metadata(&session_path)
            .expect("session metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. Origin-binding safety: refuse to send alice's token to a different server URL.
    let mismatch = srv
        .cmd()
        .args(["--profile", "alice", "--server", "http://127.0.0.1:1", "whoami"])
        .output()
        .await
        .expect("run mismatched whoami");
    assert!(!mismatch.status.success());
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_err.contains("refusing to send its token"),
        "unexpected stderr: {mismatch_err}"
    );

    // 4. Subsequent commands automatically use the profile's saved server_url.
    let me = srv.run_json(&["--profile", "alice", "whoami"]).await;
    assert_eq!(me["user"]["username"], "alice");

    let users = srv.run_json(&["--profile", "alice", "users"]).await;
    assert_eq!(users["users"].as_array().unwrap().len(), 2);

    // 5. Send messages (positional args + piped stdin).
    let m1 = srv
        .run_json(&["--profile", "alice", "send", "@bob", "Hello", "Bob!"])
        .await;
    assert_eq!(m1["seq"], 1);
    assert_eq!(m1["body"], "Hello Bob!");

    let mut piped_child = srv
        .cmd()
        .args(["--json", "--profile", "bob", "send", "@alice", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn piped send");
    {
        let mut stdin = piped_child.stdin.take().unwrap();
        stdin.write_all(b"Reply from stdin\n").await.unwrap();
    }
    let piped_out = piped_child.wait_with_output().await.unwrap();
    assert!(piped_out.status.success());
    let m2: Value = serde_json::from_slice(&piped_out.stdout).unwrap();
    assert_eq!(m2["seq"], 2);
    assert_eq!(m2["body"], "Reply from stdin");

    // 6. List chats & query history with pagination cursors.
    let chats = srv.run_json(&["--profile", "alice", "chats"]).await;
    assert_eq!(chats["conversations"].as_array().unwrap().len(), 1);
    assert_eq!(chats["conversations"][0]["last_seq"], 2);

    let full_hist = srv
        .run_json(&["--profile", "alice", "history", "@bob"])
        .await;
    assert_eq!(full_hist["messages"].as_array().unwrap().len(), 2);
    assert_eq!(full_hist["messages"][0]["body"], "Hello Bob!");
    assert_eq!(full_hist["messages"][1]["body"], "Reply from stdin");

    let page_before = srv
        .run_json(&[
            "--profile",
            "alice",
            "history",
            "@bob",
            "--limit",
            "1",
            "--before-seq",
            "2",
        ])
        .await;
    assert_eq!(page_before["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page_before["messages"][0]["seq"], 1);
    assert_eq!(page_before["has_more"], false);

    // 7. Admin validation (via ADMIN_TOKEN env) & 1-to-1 parity audit (via --admin-token-file).
    let stats_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--json", "--server", &srv.base_url, "admin", "validation"])
        .output()
        .await
        .unwrap();
    assert!(
        stats_out.status.success(),
        "admin validation failed: {}",
        String::from_utf8_lossy(&stats_out.stderr)
    );
    let stats: Value = serde_json::from_slice(&stats_out.stdout).unwrap();
    assert_eq!(stats["write_errors"], 0);
    assert_eq!(stats["read_mismatches"], 0);

    let token_file = srv.config_dir.path().join("admin_token.txt");
    std::fs::write(&token_file, format!("{ADMIN_TOKEN}\n")).unwrap();
    let audit = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "admin",
            "audit",
            "--admin-token-file",
            token_file.to_str().unwrap(),
        ])
        .await;
    assert_eq!(audit["in_sync"], true);
    assert_eq!(audit["users_checked"], 2);
    assert_eq!(audit["messages_checked"], 2);

    // 8. Logout revokes token & removes session file; login re-establishes session.
    let logged_out = srv.run_json(&["--profile", "alice", "logout"]).await;
    assert_eq!(logged_out["logged_out"], true);

    let after_logout = srv
        .cmd()
        .args(["--profile", "alice", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!after_logout.status.success());

    let relogin = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "login",
            "alice",
        ])
        .await;
    assert_eq!(relogin["user"]["username"], "alice");
}

#[tokio::test]
async fn cli_interactive_chat_and_live_watch_over_websocket() {
    let srv = CliTestServer::start().await;

    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice",
        "register",
        "alice",
    ])
    .await;
    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "bob",
        "register",
        "bob",
    ])
    .await;

    // Start Bob's live `watch --json` stream.
    let mut bob_watch = srv
        .cmd()
        .args(["--json", "--profile", "bob", "watch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bob watch");
    let bob_stdout = bob_watch.stdout.take().expect("bob stdout");
    let mut bob_lines = BufReader::new(bob_stdout).lines();

    // Wait for Bob's Connected frame so Bob is live in ConnectionHub.
    let first_line = tokio::time::timeout(Duration::from_secs(5), bob_lines.next_line())
        .await
        .expect("timeout waiting for bob connected")
        .expect("read bob stdout")
        .expect("bob stdout eof");
    let connected_frame: Value = serde_json::from_str(&first_line).expect("parse connected");
    assert_eq!(connected_frame["type"], "connected");
    assert_eq!(connected_frame["user"]["username"], "bob");

    // Run Alice's interactive `chat @bob --json` with piped input.
    let mut alice_chat = srv
        .cmd()
        .args(["--json", "--profile", "alice", "chat", "@bob", "--history", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alice chat");
    {
        let mut stdin = alice_chat.stdin.take().unwrap();
        stdin
            .write_all(b"Live over WebSocket!\n/ping\n/quit\n")
            .await
            .unwrap();
        stdin.flush().await.unwrap();
    }

    // Bob should immediately receive Alice's message frame.
    let msg_line = tokio::time::timeout(Duration::from_secs(5), bob_lines.next_line())
        .await
        .expect("timeout waiting for bob message")
        .expect("read bob message")
        .expect("bob eof before message");
    let msg_frame: Value = serde_json::from_str(&msg_line).expect("parse message frame");
    assert_eq!(msg_frame["type"], "message");
    assert_eq!(msg_frame["message"]["body"], "Live over WebSocket!");

    // Alice's chat process should exit cleanly and emit message_ack (and connected).
    let alice_out = tokio::time::timeout(Duration::from_secs(5), alice_chat.wait_with_output())
        .await
        .expect("timeout waiting for alice chat exit")
        .expect("wait alice chat");
    assert!(
        alice_out.status.success(),
        "alice chat failed: {}",
        String::from_utf8_lossy(&alice_out.stderr)
    );
    let alice_frames: Vec<Value> = String::from_utf8(alice_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse alice ndjson"))
        .collect();
    assert!(
        alice_frames
            .iter()
            .any(|f| f["type"] == "message_ack" && f["message"]["body"] == "Live over WebSocket!"),
        "expected message_ack in alice frames: {alice_frames:?}"
    );

    let _ = bob_watch.kill().await;
    let _ = bob_watch.wait().await;

    // Verify full PostgreSQL <-> db-engine parity after WS chat (via --admin-token-stdin).
    let mut audit_cmd = srv
        .cmd()
        .args([
            "--json",
            "--server",
            &srv.base_url,
            "admin",
            "audit",
            "--admin-token-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = audit_cmd.stdin.take().unwrap();
        stdin
            .write_all(format!("{ADMIN_TOKEN}\n").as_bytes())
            .await
            .unwrap();
    }
    let audit_out = audit_cmd.wait_with_output().await.unwrap();
    assert!(
        audit_out.status.success(),
        "admin audit via stdin failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
    assert_eq!(audit["messages_checked"], 1);
}

#[tokio::test]
async fn cli_security_hardening_admin_isolation_and_terminal_sanitization() {
    let srv = CliTestServer::start().await;

    // Register profiles against srv.base_url (non-default port).
    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice",
        "register",
        "alice",
    ])
    .await;
    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "bob",
        "register",
        "bob",
    ])
    .await;

    // 1. Passing --admin-token on argv MUST be rejected.
    let rejected = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "admin",
            "audit",
            "--admin-token",
            ADMIN_TOKEN,
        ])
        .output()
        .await
        .unwrap();
    assert!(!rejected.status.success());

    // 2. Omitting --server on `admin audit` MUST NOT fall back to the default profile's server_url.
    //    Point a listener on an unused port (nothing listens on 127.0.0.1:8080 in this test, OR
    //    confirm our test server does NOT receive the request by checking its failure / explicit server).
    //    Specifically, if we register default profile against a decoy listener and omit --server,
    //    the decoy must NEVER receive ADMIN_TOKEN.
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy.local_addr().unwrap();
    let decoy_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let decoy_flag = decoy_seen.clone();
    let decoy_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = decoy.accept().await {
            decoy_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });

    // Save a session pointing at the decoy server under profile "rogue".
    let rogue_session = messenger_server::cli::session::SavedSession {
        server_url: format!("http://{decoy_addr}"),
        token: "unused-token".into(),
        user: messenger_server::models::User {
            id: Uuid::new_v4(),
            username: "rogue".into(),
            created_at: messenger_server::models::utc_now_micros(),
        },
    };
    messenger_server::cli::session::save_session(srv.config_dir.path(), "rogue", &rogue_session)
        .unwrap();

    let _ = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--profile", "rogue", "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(
        !decoy_seen.load(std::sync::atomic::Ordering::SeqCst),
        "admin command leaked ADMIN_TOKEN to profile's saved server_url"
    );
    decoy_task.abort();

    // 3. Terminal escape sequences and BiDi overrides in message bodies are stripped in human output.
    let evil_body = "hello \x1b[31mRED\x1b[0m \x1b]52;c;YWJj\x07 \u{202e}spoof";
    srv.run_ok(&["--profile", "alice", "send", "@bob", evil_body])
        .await;

    let human_hist = srv
        .run_ok(&["--profile", "bob", "history", "@alice"])
        .await;
    assert!(human_hist.contains("hello RED  spoof"), "got: {human_hist:?}");
    assert!(!human_hist.contains('\x1b'));
    assert!(!human_hist.contains('\x07'));
    assert!(!human_hist.contains('\u{202e}'));

    // Raw body is still intact in --json (JSON-escaped safely by serde_json).
    let json_hist = srv
        .run_json(&["--profile", "bob", "history", "@alice"])
        .await;
    assert_eq!(json_hist["messages"][0]["body"], evil_body);
}

#[tokio::test]
async fn cli_cross_surface_read_sync_and_own_message_echo() {
    let srv = CliTestServer::start().await;

    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice",
        "register",
        "alice",
    ])
    .await;
    srv.run_ok(&[
        "--server",
        &srv.base_url,
        "--profile",
        "bob",
        "register",
        "bob",
    ])
    .await;

    // Alice opens a live `watch --json` stream (simulating a second open surface).
    let mut alice_watch = srv
        .cmd()
        .args(["--json", "--profile", "alice", "watch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alice watch");
    let mut alice_lines = BufReader::new(alice_watch.stdout.take().unwrap()).lines();

    let first = tokio::time::timeout(Duration::from_secs(5), alice_lines.next_line())
        .await
        .expect("timeout waiting for alice connected")
        .unwrap()
        .unwrap();
    let conn_frame: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(conn_frame["type"], "connected");

    // Alice sends a message from a separate CLI process -> her watch surface sees it live!
    srv.run_ok(&[
        "--profile",
        "alice",
        "send",
        "@bob",
        "Synced across surfaces!",
    ])
    .await;

    let echo_line = tokio::time::timeout(Duration::from_secs(5), alice_lines.next_line())
        .await
        .expect("timeout waiting for own-message echo")
        .unwrap()
        .unwrap();
    let echo_frame: Value = serde_json::from_str(&echo_line).unwrap();
    assert_eq!(echo_frame["type"], "message");
    assert_eq!(echo_frame["message"]["body"], "Synced across surfaces!");

    let _ = alice_watch.kill().await;
    let _ = alice_watch.wait().await;

    // Bob's `chats --json` shows unread_count == 1 and last_message snippet.
    let bob_chats = srv.run_json(&["--profile", "bob", "chats"]).await;
    assert_eq!(bob_chats["conversations"][0]["unread_count"], 1);
    assert_eq!(bob_chats["conversations"][0]["last_read_seq"], 0);
    assert_eq!(
        bob_chats["conversations"][0]["last_message"]["body"],
        "Synced across surfaces!"
    );

    // Bob marks the conversation read via `messenger read @alice`.
    let read_cursor = srv.run_json(&["--profile", "bob", "read", "@alice"]).await;
    assert_eq!(read_cursor["last_read_seq"], 1);

    let bob_chats_after = srv.run_json(&["--profile", "bob", "chats"]).await;
    assert_eq!(bob_chats_after["conversations"][0]["unread_count"], 0);
    assert_eq!(bob_chats_after["conversations"][0]["last_read_seq"], 1);

    let audit_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--json", "--server", &srv.base_url, "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(
        audit_out.status.success(),
        "admin audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
}

#[tokio::test]
async fn cli_image_transfer_byte_for_byte_send_and_download() {
    let srv = CliTestServer::start().await;

    srv.run_json(&["--server", &srv.base_url, "--profile", "alice", "register", "alice"])
        .await;
    srv.run_json(&["--server", &srv.base_url, "--profile", "bob", "register", "bob"])
        .await;

    // Create a deterministic 130 KiB PNG file containing every byte value 0x00..=0xFF.
    let tmp = tempfile::tempdir().expect("tempdir for image files");
    let src_path = tmp.path().join("sample_lossless.png");
    let dst_path = tmp.path().join("downloaded_lossless.png");

    let mut original = Vec::with_capacity(131_072);
    original.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for b in 0u8..=255 {
        original.push(b);
    }
    let mut prng: u32 = 0xDEADBEEF;
    while original.len() < 131_072 {
        prng = prng.wrapping_mul(1664525).wrapping_add(1013904223);
        original.push((prng >> 24) as u8);
    }
    std::fs::write(&src_path, &original).expect("write source png");
    let expected_sha256 = messenger_server::models::sha256_hex(&original);

    // Alice sends the image with a caption via `messenger send --image`.
    let sent = srv
        .run_json(&[
            "--profile",
            "alice",
            "send",
            "@bob",
            "--image",
            src_path.to_str().unwrap(),
            "byte-exact",
            "check",
        ])
        .await;
    assert_eq!(sent["body"], "byte-exact check");
    assert_eq!(sent["attachment"]["filename"], "sample_lossless.png");
    assert_eq!(sent["attachment"]["content_type"], "image/png");
    assert_eq!(sent["attachment"]["byte_size"], original.len());
    assert_eq!(sent["attachment"]["sha256"], expected_sha256);
    let att_id = sent["attachment"]["id"].as_str().expect("attachment id");

    // Alice also sends an image-only message via `-i` with no caption (must not block on stdin).
    let sent_no_caption = srv
        .run_json(&[
            "--profile",
            "alice",
            "send",
            "-i",
            src_path.to_str().unwrap(),
            "@bob",
        ])
        .await;
    assert_eq!(sent_no_caption["body"], "");
    assert_eq!(sent_no_caption["attachment"]["sha256"], expected_sha256);

    // Bob's human-readable `history` and `chats` render the image metadata cleanly.
    let bob_history = srv
        .cmd()
        .args(["--profile", "bob", "history", "@alice"])
        .output()
        .await
        .unwrap();
    assert!(bob_history.status.success());
    let history_txt = String::from_utf8(bob_history.stdout).unwrap();
    assert!(history_txt.contains("[image: sample_lossless.png"));
    assert!(history_txt.contains(att_id));
    assert!(history_txt.contains("byte-exact check"));

    let bob_chats = srv
        .cmd()
        .args(["--profile", "bob", "chats"])
        .output()
        .await
        .unwrap();
    assert!(bob_chats.status.success());
    let chats_txt = String::from_utf8(bob_chats.stdout).unwrap();
    assert!(chats_txt.contains("[image: sample_lossless.png]"));

    // Bob downloads the image via `messenger download` and verifies 100% byte-for-byte equality.
    let dl_meta = srv
        .run_json(&[
            "--profile",
            "bob",
            "download",
            att_id,
            "--output",
            dst_path.to_str().unwrap(),
        ])
        .await;
    assert_eq!(dl_meta["byte_size"], original.len());
    assert_eq!(dl_meta["sha256"], expected_sha256);

    let downloaded = std::fs::read(&dst_path).expect("read downloaded png");
    assert_eq!(downloaded.len(), original.len());
    assert_eq!(
        downloaded, original,
        "CLI downloaded image must match original file byte-for-byte"
    );

    // Full PostgreSQL <-> db-engine audit must confirm 1-to-1 attachment parity.
    let audit_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--json", "--server", &srv.base_url, "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(audit_out.status.success());
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
    assert_eq!(audit["attachments_checked"], 2);
}

#[tokio::test]
async fn cli_end_to_end_tls_ca_cert_password_sources_and_encrypted_storage() {
    use messenger_server::crypto::{DataCipher, load_tls_server_config};
    use messenger_server::tls;

    // 1. Generate ephemeral CA + localhost/127.0.0.1 leaf certificate with rcgen.
    let cert_dir = TempDir::new().expect("tempdir for certs");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_issuer)
        .unwrap();

    let ca_path = cert_dir.path().join("ca.pem");
    let cert_path = cert_dir.path().join("server.crt");
    let key_path = cert_dir.path().join("server.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

    // 2. Spin up an isolated Postgres + custom DB server with BOTH native TLS and AES-256-GCM at rest.
    let base = base_database_url();
    let admin_url = replace_db_name(&base, "postgres");
    let db_name = format!("messenger_test_{}", Uuid::new_v4().simple());

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect to postgres admin database");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated test database");
    admin_pool.close().await;
    let _db_guard = DbGuard {
        admin_url,
        db_name: db_name.clone(),
    };

    let db_url = replace_db_name(&base, &db_name);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&db_url)
        .await
        .expect("connect test postgres");
    let pg = PostgresStore::new(pool);
    pg.migrate().await.expect("run migrations");

    let db_tempdir = TempDir::new().expect("tempdir for custom db");
    let custom = CustomDbStore::open(db_tempdir.path().join("tls_cli.db")).expect("open custom db");
    let cipher = DataCipher::from_bytes([0x42; 32]);
    let store = MirroredStore::new(pg, custom, 100).with_cipher(Some(cipher));
    let state = AppState::with_admin_token(store, Some(ADMIN_TOKEN.to_string()))
        .with_tls_enabled(true);
    let app = build_router(state);

    let tls_cfg = load_tls_server_config(&cert_path, &key_path).expect("load TLS config");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("https://{addr}");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = tls::serve_tls(listener, app, tls_cfg, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let config_dir = TempDir::new().expect("cli config dir");
    let base_cmd = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_messenger"));
        cmd.arg("--config-dir").arg(config_dir.path());
        cmd.env_remove("MESSENGER_SERVER_URL");
        cmd.env_remove("MESSENGER_PROFILE");
        cmd.env_remove("MESSENGER_PASSWORD");
        cmd.env_remove("MESSENGER_CA_CERT");
        cmd.env_remove("ADMIN_TOKEN");
        cmd
    };

    // 3. Without --ca-cert, self-signed HTTPS server must be rejected (no silent cert skipping).
    let untrusted = base_cmd()
        .args(["--server", &base_url, "health"])
        .output()
        .await
        .unwrap();
    assert!(!untrusted.status.success(), "untrusted self-signed cert must fail");

    // 4. With --ca-cert, /health succeeds and reports both tls=true and encryption_at_rest=true.
    let health_out = base_cmd()
        .args([
            "--json",
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server",
            &base_url,
            "health",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        health_out.status.success(),
        "HTTPS health failed: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let health: Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["tls"], true);
    assert_eq!(health["encryption_at_rest"], true);

    // 5. Register alice via --password-stdin and bob via --password-file over HTTPS.
    let mut alice_proc = base_cmd()
        .args([
            "--json",
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server",
            &base_url,
            "--profile",
            "alice",
            "register",
            "alice",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    alice_proc
        .stdin
        .take()
        .unwrap()
        .write_all(b"alice-tls-secret-pw\n")
        .await
        .unwrap();
    let alice_out = alice_proc.wait_with_output().await.unwrap();
    assert!(
        alice_out.status.success(),
        "alice register failed: {}",
        String::from_utf8_lossy(&alice_out.stderr)
    );

    let bob_pw_file = cert_dir.path().join("bob.pw");
    std::fs::write(&bob_pw_file, "bob-tls-secret-pw\n").unwrap();
    let bob_out = base_cmd()
        .args([
            "--json",
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server",
            &base_url,
            "--profile",
            "bob",
            "register",
            "bob",
            "--password-file",
            bob_pw_file.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        bob_out.status.success(),
        "bob register failed: {}",
        String::from_utf8_lossy(&bob_out.stderr)
    );

    // Wrong password login over HTTPS fails with 401.
    let bad_login = base_cmd()
        .env("MESSENGER_PASSWORD", "wrong-password-999")
        .args([
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server",
            &base_url,
            "--profile",
            "alice-bad",
            "login",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(!bad_login.status.success());

    // 6. Test live WSS (`wss://`) via `messenger watch` while Alice sends a message over HTTPS!
    let mut watch_child = base_cmd()
        .env("MESSENGER_CA_CERT", &ca_path)
        .args(["--json", "--profile", "bob", "watch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut watch_lines = BufReader::new(watch_child.stdout.take().unwrap()).lines();

    let first_line = tokio::time::timeout(Duration::from_secs(5), watch_lines.next_line())
        .await
        .expect("timed out waiting for WSS connected frame")
        .unwrap()
        .expect("connected line");
    let first_json: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(first_json["type"], "connected");
    assert_eq!(first_json["user"]["username"], "bob");

    let send_out = base_cmd()
        .env("MESSENGER_CA_CERT", &ca_path)
        .args(["--json", "--profile", "alice", "send", "@bob", "Hello over HTTPS + WSS!"])
        .output()
        .await
        .unwrap();
    assert!(
        send_out.status.success(),
        "HTTPS send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    let msg_line = tokio::time::timeout(Duration::from_secs(5), watch_lines.next_line())
        .await
        .expect("timed out waiting for WSS message frame")
        .unwrap()
        .expect("message line");
    let msg_json: Value = serde_json::from_str(&msg_line).unwrap();
    assert_eq!(msg_json["type"], "message");
    assert_eq!(msg_json["message"]["body"], "Hello over HTTPS + WSS!");

    let _ = watch_child.kill().await;

    // 7. Run admin audit over HTTPS to confirm 100% 1-to-1 encrypted parity.
    let audit_out = base_cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .env("MESSENGER_CA_CERT", &ca_path)
        .args(["--json", "--server", &base_url, "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(
        audit_out.status.success(),
        "HTTPS audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
    assert_eq!(audit["messages_checked"], 1);

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

async fn read_line_matching(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    needle: &str,
    label: &str,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut seen = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for {label} containing {needle:?}; seen lines: {seen:?}"
        );
        let line = tokio::time::timeout(remaining, lines.next_line())
            .await
            .unwrap_or_else(|_| {
                panic!("timed out waiting for {label} containing {needle:?}; seen lines: {seen:?}")
            })
            .expect("read child stdout")
            .unwrap_or_else(|| {
                panic!("EOF on {label} before seeing {needle:?}; seen lines: {seen:?}")
            });
        if line.contains(needle) {
            return line;
        }
        seen.push(line);
    }
}

#[tokio::test]
async fn cli_group_lifecycle_messaging_images_and_permissions() {
    let srv = CliTestServer::start().await;

    let alice_reg = srv
        .run_json(&["--server", &srv.base_url, "--profile", "alice", "register", "alice"])
        .await;
    let bob_reg = srv
        .run_json(&["--server", &srv.base_url, "--profile", "bob", "register", "bob"])
        .await;
    let carol_reg = srv
        .run_json(&["--server", &srv.base_url, "--profile", "carol", "register", "carol"])
        .await;
    let _dave_reg = srv
        .run_json(&["--server", &srv.base_url, "--profile", "dave", "register", "dave"])
        .await;
    let _erin_reg = srv
        .run_json(&["--server", &srv.base_url, "--profile", "erin", "register", "erin"])
        .await;

    let alice_id = alice_reg["user"]["id"].as_str().unwrap().to_string();
    let bob_id = bob_reg["user"]["id"].as_str().unwrap().to_string();
    let carol_id = carol_reg["user"]["id"].as_str().unwrap().to_string();

    // 1. Create a 1-1 DM so we can verify `group list` excludes DMs and `conversations` distinguishes both.
    srv.run_ok(&["--profile", "alice", "send", "@bob", "Direct ping"])
        .await;

    // 2. Create a group using both `@username` and bare `username` arguments (defaults share_history_with_new_members=false).
    let created = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "create",
            "Design",
            "@bob",
            "carol",
        ])
        .await;
    assert_eq!(created["kind"], "group");
    assert_eq!(created["name"], "Design");
    assert_eq!(created["creator_id"], alice_id);
    assert_eq!(created["share_history_with_new_members"], false);
    assert_eq!(created["members"].as_array().unwrap().len(), 3);
    let group_id = created["id"].as_str().unwrap().to_string();

    // 3. `group list` shows ONLY group conversations (not the 1-1 DM) and displays history visibility.
    let group_list_json = srv
        .run_json(&["--profile", "alice", "group", "list"])
        .await;
    let groups_arr = group_list_json["groups"].as_array().unwrap();
    assert_eq!(groups_arr.len(), 1);
    assert_eq!(groups_arr[0]["id"], group_id);
    assert_eq!(groups_arr[0]["name"], "Design");
    assert_eq!(groups_arr[0]["share_history_with_new_members"], false);

    let group_list_human = srv.run_ok(&["--profile", "alice", "group", "list"]).await;
    assert!(group_list_human.contains("Design"), "got: {group_list_human}");
    assert!(group_list_human.contains("new-only"), "got: {group_list_human}");
    assert!(group_list_human.contains(&group_id), "got: {group_list_human}");
    assert!(!group_list_human.contains("@bob"), "1-1 DM leaked into group list: {group_list_human}");

    // 4. `group members` resolves case-insensitively, marks the owner, and shows history visibility.
    let members_human = srv
        .run_ok(&["--profile", "bob", "group", "members", "design"])
        .await;
    assert!(members_human.contains("@alice (owner)"), "got: {members_human}");
    assert!(members_human.contains("@bob"), "got: {members_human}");
    assert!(members_human.contains("@carol"), "got: {members_human}");
    assert!(
        members_human.contains("History for new members: off"),
        "got: {members_human}"
    );

    let members_json = srv
        .run_json(&["--profile", "bob", "group", "members", &group_id])
        .await;
    assert_eq!(members_json["conversation_id"], group_id);
    assert_eq!(members_json["creator_id"], alice_id);
    assert_eq!(members_json["share_history_with_new_members"], false);
    assert_eq!(members_json["members"].as_array().unwrap().len(), 3);

    // 5. Send text & lossless image to the group via `--group`.
    let m1 = srv
        .run_json(&[
            "--profile",
            "alice",
            "send",
            "--group",
            "Design",
            "Kickoff",
            "at",
            "2pm",
        ])
        .await;
    assert_eq!(m1["seq"], 1);
    assert_eq!(m1["body"], "Kickoff at 2pm");
    assert!(m1["recipient_id"].is_null());

    let m2 = srv
        .run_json(&["--profile", "bob", "send", "--group", "design", "Sounds good!"])
        .await;
    assert_eq!(m2["seq"], 2);
    assert_eq!(m2["body"], "Sounds good!");

    // Lossless binary PNG send to group + byte-for-byte download by carol.
    let tmp = TempDir::new().expect("tempdir for group image");
    let src_img = tmp.path().join("group_spec.png");
    let dst_img = tmp.path().join("group_spec_dl.png");
    let mut original = Vec::with_capacity(65_536);
    original.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for b in 0u8..=255 {
        original.push(b);
    }
    let mut prng: u32 = 0xCAFEBABE;
    while original.len() < 65_536 {
        prng = prng.wrapping_mul(1664525).wrapping_add(1013904223);
        original.push((prng >> 24) as u8);
    }
    std::fs::write(&src_img, &original).unwrap();
    let expected_sha256 = messenger_server::models::sha256_hex(&original);

    let m3 = srv
        .run_json(&[
            "--profile",
            "alice",
            "send",
            "--group",
            "Design",
            "--image",
            src_img.to_str().unwrap(),
            "Spec diagram",
        ])
        .await;
    assert_eq!(m3["seq"], 3);
    assert_eq!(m3["body"], "Spec diagram");
    assert_eq!(m3["attachment"]["sha256"], expected_sha256);
    assert_eq!(m3["attachment"]["byte_size"], original.len());
    let att_id = m3["attachment"]["id"].as_str().unwrap().to_string();

    let dl = srv
        .run_json(&[
            "--profile",
            "carol",
            "download",
            &att_id,
            "-o",
            dst_img.to_str().unwrap(),
        ])
        .await;
    assert_eq!(dl["sha256"], expected_sha256);
    assert_eq!(
        std::fs::read(&dst_img).unwrap(),
        original,
        "group image download must match original byte-for-byte"
    );

    // 6. `conversations` distinguishes 1-1 DM vs `[group] Design (3 members)` and shows `@sender:` preview.
    let bob_convs_human = srv.run_ok(&["--profile", "bob", "conversations"]).await;
    assert!(bob_convs_human.contains("@alice"), "got: {bob_convs_human}");
    assert!(
        bob_convs_human.contains("[group] Design (3 members)"),
        "got: {bob_convs_human}"
    );
    assert!(
        bob_convs_human.contains("@alice: [image: group_spec.png]"),
        "got: {bob_convs_human}"
    );

    // Before reading history, carol has unread_count == 3 on the group.
    let carol_groups_before = srv.run_json(&["--profile", "carol", "group", "list"]).await;
    assert_eq!(carol_groups_before["groups"][0]["unread_count"], 3);

    // 7. `history --group` shows `@sender` on every group message, omits 1-1 `✓`/`✓✓`, and advances read cursor.
    let hist_human = srv
        .run_ok(&["--profile", "carol", "history", "--group", "Design"])
        .await;
    assert!(hist_human.contains("@alice: Kickoff at 2pm"), "got: {hist_human}");
    assert!(hist_human.contains("@bob: Sounds good!"), "got: {hist_human}");
    assert!(hist_human.contains("@alice: [image: group_spec.png"), "got: {hist_human}");
    assert!(!hist_human.contains('✓'), "group history must not display 1-1 receipts: {hist_human}");

    let carol_groups_after = srv.run_json(&["--profile", "carol", "group", "list"]).await;
    assert_eq!(carol_groups_after["groups"][0]["unread_count"], 0);
    assert_eq!(carol_groups_after["groups"][0]["last_read_seq"], 3);

    // Test `--before` pagination alias on `history --group`.
    let hist_page = srv
        .run_json(&[
            "--profile",
            "carol",
            "history",
            "--group",
            "Design",
            "--limit",
            "1",
            "--before",
            "3",
        ])
        .await;
    assert_eq!(hist_page["messages"].as_array().unwrap().len(), 1);
    assert_eq!(hist_page["messages"][0]["seq"], 2);

    // 8. `group rename`: non-owner fails cleanly, owner succeeds.
    let non_owner_rename = srv
        .cmd()
        .args(["--profile", "bob", "group", "rename", "Design", "Hijacked"])
        .output()
        .await
        .unwrap();
    assert!(!non_owner_rename.status.success());

    let renamed = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "rename",
            "Design",
            "Product Design",
        ])
        .await;
    assert_eq!(renamed["name"], "Product Design");

    // 9. `group add`, `group history-visibility`, `--share-history`, and `group remove`:
    // Under the default (`share_history_with_new_members = false`), newly added `dave` sees 0
    // pre-join messages (and cannot download pre-join attachments), but DOES see new post-join messages.
    let added = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "add",
            "Product Design",
            "@dave",
        ])
        .await;
    assert_eq!(added["members"].as_array().unwrap().len(), 4);

    let dave_hist_pre_join = srv
        .run_json(&["--profile", "dave", "history", "--group", "Product Design"])
        .await;
    assert_eq!(
        dave_hist_pre_join["messages"].as_array().unwrap().len(),
        0,
        "new joiner must not see pre-join messages when share_history_with_new_members=false"
    );

    // Pre-join image attachment is also blocked for dave.
    let dave_pre_join_dl = srv
        .cmd()
        .args([
            "--profile",
            "dave",
            "download",
            &att_id,
            "-o",
            tmp.path().join("dave_blocked.png").to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!dave_pre_join_dl.status.success());

    // A new message sent after dave joins IS visible to dave.
    let m4 = srv
        .run_json(&[
            "--profile",
            "alice",
            "send",
            "--group",
            "Product Design",
            "Welcome Dave!",
        ])
        .await;
    assert_eq!(m4["seq"], 4);

    let dave_hist_post_join = srv
        .run_json(&["--profile", "dave", "history", "--group", "Product Design"])
        .await;
    let dave_msgs = dave_hist_post_join["messages"].as_array().unwrap();
    assert_eq!(dave_msgs.len(), 1);
    assert_eq!(dave_msgs[0]["seq"], 4);
    assert_eq!(dave_msgs[0]["body"], "Welcome Dave!");

    let removed = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "remove",
            "Product Design",
            "@dave",
        ])
        .await;
    assert_eq!(removed["members"].as_array().unwrap().len(), 3);

    // Removed member gets clean error on subsequent `history --group` and `send --group` (both by ID and name).
    for bad_args in [
        vec!["--profile", "dave", "history", "--group", &group_id],
        vec!["--profile", "dave", "send", "--group", &group_id, "blocked"],
        vec!["--profile", "dave", "history", "--group", "Product Design"],
    ] {
        let res = srv.cmd().args(&bad_args).output().await.unwrap();
        assert!(
            !res.status.success(),
            "expected removed member to fail for {bad_args:?}"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("error:"),
            "expected clean error message, got: {stderr}"
        );
    }

    // 9b. `group history-visibility`: non-owner fails cleanly, owner toggles `on`, newly added `erin` sees full history.
    let non_owner_vis = srv
        .cmd()
        .args([
            "--profile",
            "bob",
            "group",
            "history-visibility",
            "Product Design",
            "on",
        ])
        .output()
        .await
        .unwrap();
    assert!(!non_owner_vis.status.success());

    let vis_on = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "history-visibility",
            "Product Design",
            "on",
        ])
        .await;
    assert_eq!(vis_on["share_history_with_new_members"], true);

    let list_after_on = srv.run_ok(&["--profile", "alice", "group", "list"]).await;
    assert!(list_after_on.contains("shared"), "got: {list_after_on}");

    let members_after_on = srv
        .run_ok(&["--profile", "alice", "group", "members", "Product Design"])
        .await;
    assert!(
        members_after_on.contains("History for new members: on (shared"),
        "got: {members_after_on}"
    );

    // Add erin while history visibility is `on` -> erin sees all 4 prior messages and can download pre-join image.
    let added_erin = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "add",
            "Product Design",
            "@erin",
        ])
        .await;
    assert_eq!(added_erin["members"].as_array().unwrap().len(), 4);

    let erin_hist = srv
        .run_json(&["--profile", "erin", "history", "--group", "Product Design"])
        .await;
    assert_eq!(
        erin_hist["messages"].as_array().unwrap().len(),
        4,
        "new joiner must see full pre-join history when share_history_with_new_members=true"
    );
    let erin_dl_path = tmp.path().join("erin_shared.png");
    let erin_dl = srv
        .run_json(&[
            "--profile",
            "erin",
            "download",
            &att_id,
            "-o",
            erin_dl_path.to_str().unwrap(),
        ])
        .await;
    assert_eq!(erin_dl["sha256"], expected_sha256);

    // Toggle back `off` and remove erin so remaining members are alice, bob, carol.
    let vis_off = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "history-visibility",
            "Product Design",
            "off",
        ])
        .await;
    assert_eq!(vis_off["share_history_with_new_members"], false);
    srv.run_json(&[
        "--profile",
        "alice",
        "group",
        "remove",
        "Product Design",
        "@erin",
    ])
    .await;

    // 9c. `group create --share-history` creates a group with `share_history_with_new_members = true` from the start.
    let shared_group = srv
        .run_json(&[
            "--profile",
            "alice",
            "group",
            "create",
            "--share-history",
            "Open Archive",
            "@bob",
        ])
        .await;
    assert_eq!(shared_group["share_history_with_new_members"], true);
    srv.run_json(&[
        "--profile",
        "alice",
        "send",
        "--group",
        "Open Archive",
        "Archive entry 1",
    ])
    .await;
    srv.run_json(&[
        "--profile",
        "alice",
        "group",
        "add",
        "Open Archive",
        "@carol",
    ])
    .await;
    let carol_archive_hist = srv
        .run_json(&["--profile", "carol", "history", "--group", "Open Archive"])
        .await;
    assert_eq!(carol_archive_hist["messages"].as_array().unwrap().len(), 1);
    assert_eq!(carol_archive_hist["messages"][0]["body"], "Archive entry 1");

    // 10. Ambiguous group name resolution fails clearly listing both matching IDs.
    let dup1 = srv
        .run_json(&["--profile", "alice", "group", "create", "Standup", "@bob"])
        .await;
    let dup2 = srv
        .run_json(&["--profile", "alice", "group", "create", "Standup", "@carol"])
        .await;
    let dup1_id = dup1["id"].as_str().unwrap();
    let dup2_id = dup2["id"].as_str().unwrap();

    let ambig = srv
        .cmd()
        .args(["--profile", "alice", "group", "members", "Standup"])
        .output()
        .await
        .unwrap();
    assert!(!ambig.status.success());
    let ambig_err = String::from_utf8_lossy(&ambig.stderr);
    assert!(
        ambig_err.contains("ambiguous")
            && ambig_err.contains(dup1_id)
            && ambig_err.contains(dup2_id),
        "expected ambiguous error listing both IDs, got: {ambig_err}"
    );

    // Disambiguating by UUID succeeds.
    let disambig = srv
        .run_json(&["--profile", "alice", "group", "members", dup1_id])
        .await;
    assert_eq!(disambig["conversation_id"], dup1_id);

    // 11. `group leave` by owner transfers ownership deterministically to smallest remaining member UUID.
    let expected_new_owner = if Uuid::parse_str(&bob_id).unwrap() < Uuid::parse_str(&carol_id).unwrap()
    {
        ("bob", bob_id.clone())
    } else {
        ("carol", carol_id.clone())
    };

    let left = srv
        .run_json(&["--profile", "alice", "group", "leave", "Product Design"])
        .await;
    assert_eq!(left["members"].as_array().unwrap().len(), 2);
    assert_eq!(left["creator_id"], expected_new_owner.1);

    let members_after_leave = srv
        .run_ok(&[
            "--profile",
            expected_new_owner.0,
            "group",
            "members",
            "Product Design",
        ])
        .await;
    assert!(
        members_after_leave.contains(&format!("@{} (owner)", expected_new_owner.0)),
        "expected new owner marker, got: {members_after_leave}"
    );

    // New owner can now rename the group.
    let renamed_by_new_owner = srv
        .run_json(&[
            "--profile",
            expected_new_owner.0,
            "group",
            "rename",
            "Product Design",
            "Design v2",
        ])
        .await;
    assert_eq!(renamed_by_new_owner["name"], "Design v2");

    // 12. Full PostgreSQL <-> db-engine 1-to-1 parity audit must pass.
    let audit_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--json", "--server", &srv.base_url, "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(
        audit_out.status.success(),
        "admin audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
}

#[tokio::test]
async fn cli_group_interactive_chat_and_live_watch_events() {
    let srv = CliTestServer::start().await;

    srv.run_ok(&["--server", &srv.base_url, "--profile", "alice", "register", "alice"])
        .await;
    srv.run_ok(&["--server", &srv.base_url, "--profile", "bob", "register", "bob"])
        .await;
    srv.run_ok(&["--server", &srv.base_url, "--profile", "carol", "register", "carol"])
        .await;

    srv.run_json(&[
        "--profile",
        "alice",
        "group",
        "create",
        "Alpha",
        "@bob",
        "@carol",
    ])
    .await;

    // Start Carol's human-readable `watch` stream.
    let mut carol_watch = srv
        .cmd()
        .args(["--profile", "carol", "watch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn carol watch");
    let mut carol_lines = BufReader::new(carol_watch.stdout.take().unwrap()).lines();
    read_line_matching(&mut carol_lines, "connected as @carol", "carol watch").await;

    // Start Bob's interactive `chat --group Alpha --history 0`.
    let mut bob_chat = srv
        .cmd()
        .args(["--profile", "bob", "chat", "--group", "Alpha", "--history", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bob group chat");
    let mut bob_stdin = bob_chat.stdin.take().unwrap();
    let mut bob_lines = BufReader::new(bob_chat.stdout.take().unwrap()).lines();
    read_line_matching(
        &mut bob_lines,
        "chatting in [group] Alpha (3 members)",
        "bob chat",
    )
    .await;

    // Alice sends a group message -> both Carol's `watch` and Bob's `chat --group` receive it live.
    srv.run_ok(&[
        "--profile",
        "alice",
        "send",
        "--group",
        "Alpha",
        "Welcome everyone!",
    ])
    .await;

    let carol_msg = read_line_matching(
        &mut carol_lines,
        "[Alpha] @alice: Welcome everyone!",
        "carol watch group msg",
    )
    .await;
    assert!(carol_msg.contains("[Alpha] @alice: Welcome everyone!"));

    let bob_msg = read_line_matching(
        &mut bob_lines,
        "@alice: Welcome everyone!",
        "bob chat group msg",
    )
    .await;
    assert!(!bob_msg.contains('✓'));

    // Bob types a live message in his interactive group chat -> Carol sees `[Alpha] @bob: ...`.
    bob_stdin.write_all(b"Hi from group chat!\n").await.unwrap();
    bob_stdin.flush().await.unwrap();

    read_line_matching(
        &mut carol_lines,
        "[Alpha] @bob: Hi from group chat!",
        "carol watch bob msg",
    )
    .await;

    // Alice renames the group -> both Bob (`chat --group`) and Carol (`watch`) see ConversationUpdated notice.
    srv.run_ok(&["--profile", "alice", "group", "rename", "Alpha", "Beta"])
        .await;

    read_line_matching(
        &mut carol_lines,
        "[group updated] [Beta]",
        "carol watch rename",
    )
    .await;
    read_line_matching(
        &mut bob_lines,
        "[group updated] renamed to \"Beta\"",
        "bob chat rename",
    )
    .await;

    // Alice removes Bob -> Bob's interactive `chat --group` notifies him and exits gracefully (status 0).
    srv.run_ok(&["--profile", "alice", "group", "remove", "Beta", "@bob"])
        .await;

    read_line_matching(
        &mut bob_lines,
        "[group removed]",
        "bob chat removal notice",
    )
    .await;
    drop(bob_stdin);
    let bob_status = tokio::time::timeout(Duration::from_secs(5), bob_chat.wait())
        .await
        .expect("timed out waiting for bob chat graceful exit")
        .expect("wait bob chat");
    assert!(
        bob_status.success(),
        "bob chat should exit cleanly (code 0) when removed from group, got {bob_status:?}"
    );

    // Alice removes Carol -> Carol's `watch` prints `[group removed] [Beta]`.
    srv.run_ok(&["--profile", "alice", "group", "remove", "Beta", "@carol"])
        .await;
    read_line_matching(
        &mut carol_lines,
        "[group removed] [Beta]",
        "carol watch removal",
    )
    .await;

    let _ = carol_watch.kill().await;
    let _ = carol_watch.wait().await;
}

#[tokio::test]
async fn cli_invite_code_registration_env_file_and_secret_hygiene() {
    const INVITE_CODE: &str = "cli-invite-secret-2026";
    let srv = CliTestServer::start_with_state(|state| {
        state.with_registration_invite_code(Some(INVITE_CODE.to_string().into()))
    })
    .await;

    // 1. `/health` reports `registration_mode = "invite_only"` in both JSON and human output.
    let health_json = srv.run_json(&["--server", &srv.base_url, "health"]).await;
    assert_eq!(health_json["registration_mode"], "invite_only");
    let health_human = srv.run_ok(&["--server", &srv.base_url, "health"]).await;
    assert!(
        health_human.contains("Registration: invite_only"),
        "got: {health_human}"
    );

    // 2. Missing invite code (non-TTY, no env, no file) fails cleanly.
    let missing = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "register",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(!missing.status.success());
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("invite code"),
        "expected invite code error, got: {missing_err}"
    );

    // 3. Plain `--invite-code` argv flag is rejected and never echoes the secret.
    let argv_secret = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "register",
            "alice",
            "--invite-code",
            INVITE_CODE,
        ])
        .output()
        .await
        .unwrap();
    assert!(!argv_secret.status.success());
    let argv_err = String::from_utf8_lossy(&argv_secret.stderr);
    assert!(
        argv_err.contains("--invite-code is disabled") && !argv_err.contains(INVITE_CODE),
        "expected secret-hygiene rejection without secret echo, got: {argv_err}"
    );

    // 4. Wrong `MESSENGER_INVITE_CODE` fails cleanly with 403.
    let wrong_env = srv
        .cmd()
        .env("MESSENGER_INVITE_CODE", "wrong-invite-code")
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "register",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(!wrong_env.status.success());
    let wrong_env_err = String::from_utf8_lossy(&wrong_env.stderr);
    assert!(
        wrong_env_err.contains("403"),
        "expected 403 for wrong invite code, got: {wrong_env_err}"
    );

    // 5. Valid `MESSENGER_INVITE_CODE` (with surrounding whitespace trimmed) succeeds.
    let alice_out = srv
        .cmd()
        .env("MESSENGER_INVITE_CODE", format!("  {INVITE_CODE}  "))
        .args([
            "--json",
            "--server",
            &srv.base_url,
            "--profile",
            "alice",
            "register",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        alice_out.status.success(),
        "register with valid MESSENGER_INVITE_CODE failed: {}",
        String::from_utf8_lossy(&alice_out.stderr)
    );
    let alice_reg: Value = serde_json::from_slice(&alice_out.stdout).unwrap();
    assert_eq!(alice_reg["user"]["username"], "alice");

    // 6. Wrong `--invite-code-file` fails cleanly with 403.
    let tmp = TempDir::new().expect("tempdir for invite files");
    let wrong_file = tmp.path().join("wrong_invite.txt");
    std::fs::write(&wrong_file, "nope-not-valid\n").unwrap();
    let wrong_file_out = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "bob",
            "register",
            "bob",
            "--invite-code-file",
            wrong_file.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!wrong_file_out.status.success());
    let wrong_file_err = String::from_utf8_lossy(&wrong_file_out.stderr);
    assert!(
        wrong_file_err.contains("403"),
        "expected 403 for wrong invite code file, got: {wrong_file_err}"
    );

    // 7. Valid `--invite-code-file` (trimmed) succeeds, and symlink invite file is rejected on Unix.
    let valid_file = tmp.path().join("valid_invite.txt");
    std::fs::write(&valid_file, format!("  {INVITE_CODE}\r\n")).unwrap();

    #[cfg(unix)]
    {
        let symlink_file = tmp.path().join("invite_link.txt");
        std::os::unix::fs::symlink(&valid_file, &symlink_file).unwrap();
        let symlink_out = srv
            .cmd()
            .args([
                "--server",
                &srv.base_url,
                "--profile",
                "bob",
                "register",
                "bob",
                "--invite-code-file",
                symlink_file.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        assert!(!symlink_out.status.success());
        let symlink_err = String::from_utf8_lossy(&symlink_out.stderr);
        assert!(
            symlink_err.contains("regular file"),
            "expected symlink rejection, got: {symlink_err}"
        );
    }

    let bob_reg = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "--profile",
            "bob",
            "register",
            "bob",
            "--invite-code-file",
            valid_file.to_str().unwrap(),
        ])
        .await;
    assert_eq!(bob_reg["user"]["username"], "bob");

    // Both profiles are authenticated and usable.
    let alice_me = srv.run_json(&["--profile", "alice", "whoami"]).await;
    assert_eq!(alice_me["user"]["username"], "alice");
    let bob_me = srv.run_json(&["--profile", "bob", "whoami"]).await;
    assert_eq!(bob_me["user"]["username"], "bob");
}

#[tokio::test]
async fn cli_sessions_list_revoke_and_logout_all() {
    let srv = CliTestServer::start().await;

    // Register alice (profile alice1) and create two additional sessions (alice2, alice3), plus bob.
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice1",
        "register",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice2",
        "login",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice3",
        "login",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "bob",
        "register",
        "bob",
    ])
    .await;

    // 1. `sessions --json` lists all 3 active sessions, exactly 1 current, no token leaked.
    let list_json = srv.run_json(&["--profile", "alice1", "sessions"]).await;
    let sessions = list_json["sessions"].as_array().expect("sessions array");
    assert_eq!(sessions.len(), 3);
    assert_eq!(
        sessions
            .iter()
            .filter(|s| s["is_current"] == Value::Bool(true))
            .count(),
        1
    );
    for s in sessions {
        assert!(s.get("token").is_none(), "session JSON must never expose token");
        assert!(s["id"].as_str().is_some());
        assert!(s["created_at"].as_str().is_some());
        assert!(s["last_seen_at"].as_str().is_some());
        assert!(s["expires_at"].as_str().is_some());
        assert!(
            s["user_agent"]
                .as_str()
                .is_some_and(|ua| ua.starts_with("messenger-cli/")),
            "expected messenger-cli user_agent, got: {s:?}"
        );
    }

    // Human-readable `sessions` table displays all expected columns and metadata.
    let human_sessions = srv.run_ok(&["--profile", "alice1", "sessions"]).await;
    for col in ["ID", "CURRENT", "LAST SEEN", "CREATED", "EXPIRES", "CLIENT"] {
        assert!(
            human_sessions.contains(col),
            "expected column {col} in:\n{human_sessions}"
        );
    }
    assert!(human_sessions.contains("yes"));
    assert!(human_sessions.contains("no"));
    assert!(human_sessions.contains("messenger-cli/"));

    // Identify alice2's session ID via alice2's own `sessions --json`.
    let alice2_list = srv.run_json(&["--profile", "alice2", "sessions"]).await;
    let alice2_id = alice2_list["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["is_current"] == Value::Bool(true))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let alice1_id = sessions
        .iter()
        .find(|s| s["is_current"] == Value::Bool(true))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let bob_list = srv.run_json(&["--profile", "bob", "sessions"]).await;
    let bob_session_id = bob_list["sessions"][0]["id"].as_str().unwrap().to_string();

    // 2. Revoke alice2's session from alice1.
    let revoke_other = srv
        .run_json(&["--profile", "alice1", "sessions", "revoke", &alice2_id])
        .await;
    assert_eq!(revoke_other["revoked"], true);
    assert_eq!(revoke_other["session_id"], alice2_id);
    assert_eq!(revoke_other["revoked_current"], false);
    assert_eq!(revoke_other["local_session_removed"], false);

    // alice2 is now unauthorized; alice1 and alice3 remain valid.
    let alice2_whoami = srv
        .cmd()
        .args(["--profile", "alice2", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!alice2_whoami.status.success());
    assert!(String::from_utf8_lossy(&alice2_whoami.stderr).contains("401"));

    srv.run_json(&["--profile", "alice1", "whoami"]).await;
    srv.run_json(&["--profile", "alice3", "whoami"]).await;

    // 3. Error cases: invalid UUID, nonexistent UUID, and another user's session ID.
    let invalid_id = srv
        .cmd()
        .args(["--profile", "alice1", "sessions", "revoke", "not-a-uuid"])
        .output()
        .await
        .unwrap();
    assert!(!invalid_id.status.success());
    assert!(String::from_utf8_lossy(&invalid_id.stderr).contains("expected a UUID"));

    let unknown_id = Uuid::new_v4().to_string();
    let missing_sess = srv
        .cmd()
        .args(["--profile", "alice1", "sessions", "revoke", &unknown_id])
        .output()
        .await
        .unwrap();
    assert!(!missing_sess.status.success());
    assert!(String::from_utf8_lossy(&missing_sess.stderr).contains("404"));

    let cross_user = srv
        .cmd()
        .args(["--profile", "alice1", "sessions", "revoke", &bob_session_id])
        .output()
        .await
        .unwrap();
    assert!(!cross_user.status.success());
    assert!(String::from_utf8_lossy(&cross_user.stderr).contains("404"));

    // 4. Revoking alice1's own current session also removes its local profile file.
    let revoke_self = srv
        .run_json(&["--profile", "alice1", "sessions", "revoke", &alice1_id])
        .await;
    assert_eq!(revoke_self["revoked"], true);
    assert_eq!(revoke_self["revoked_current"], true);
    assert_eq!(revoke_self["local_session_removed"], true);
    assert!(
        !srv.config_dir
            .path()
            .join("sessions")
            .join("alice1.json")
            .exists(),
        "local profile file should be deleted when current session is revoked"
    );

    // 5. Re-login alice1 & alice2 (now alice1, alice2, alice3 = 3 active sessions).
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice1",
        "login",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice2",
        "login",
        "alice",
    ])
    .await;

    // `logout --keep-current` without `--all` is rejected.
    let bad_logout = srv
        .cmd()
        .args(["--profile", "alice1", "logout", "--keep-current"])
        .output()
        .await
        .unwrap();
    assert!(!bad_logout.status.success());
    assert!(String::from_utf8_lossy(&bad_logout.stderr).contains("--keep-current requires --all"));

    // 6. `logout --all --keep-current` revokes alice2 & alice3 while preserving alice1.
    let logout_others = srv
        .run_json(&["--profile", "alice1", "logout", "--all", "--keep-current"])
        .await;
    assert_eq!(logout_others["all"], true);
    assert_eq!(logout_others["keep_current"], true);
    assert_eq!(logout_others["logged_out"], false);
    assert_eq!(logout_others["local_session_removed"], false);
    assert_eq!(logout_others["revoked_sessions"], 2);

    assert!(
        srv.config_dir
            .path()
            .join("sessions")
            .join("alice1.json")
            .exists()
    );
    let remaining = srv.run_json(&["--profile", "alice1", "sessions"]).await;
    assert_eq!(remaining["sessions"].as_array().unwrap().len(), 1);

    for dead_profile in ["alice2", "alice3"] {
        let out = srv
            .cmd()
            .args(["--profile", dead_profile, "whoami"])
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("401"));
    }

    // 7. Re-login alice2, then `logout --all` revokes both sessions and deletes alice1's profile.
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice2",
        "login",
        "alice",
    ])
    .await;
    let logout_all = srv
        .run_json(&["--profile", "alice1", "logout", "--all"])
        .await;
    assert_eq!(logout_all["all"], true);
    assert_eq!(logout_all["keep_current"], false);
    assert_eq!(logout_all["logged_out"], true);
    assert_eq!(logout_all["local_session_removed"], true);
    assert_eq!(logout_all["revoked_sessions"], 2);

    assert!(
        !srv.config_dir
            .path()
            .join("sessions")
            .join("alice1.json")
            .exists()
    );
    let alice2_dead = srv
        .cmd()
        .args(["--profile", "alice2", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!alice2_dead.status.success());
    assert!(String::from_utf8_lossy(&alice2_dead.stderr).contains("401"));

    // `logout --all` when not signed in fails cleanly.
    let logout_all_unauth = srv
        .cmd()
        .args(["--profile", "alice1", "logout", "--all"])
        .output()
        .await
        .unwrap();
    assert!(!logout_all_unauth.status.success());
    assert!(String::from_utf8_lossy(&logout_all_unauth.stderr).contains("not signed in"));
}

#[tokio::test]
async fn cli_change_password_rotation_logout_all_and_secret_hygiene() {
    const NEW_PASSWORD_1: &str = "rotated-secret-password-2026!";
    const NEW_PASSWORD_2: &str = "second-rotated-password-2026!";
    const NEW_PASSWORD_3: &str = "third-rotated-password-2026!";

    let srv = CliTestServer::start().await;

    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice1",
        "register",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice2",
        "login",
        "alice",
    ])
    .await;

    let original_session =
        messenger_server::cli::session::load_session(srv.config_dir.path(), "alice1")
            .unwrap()
            .expect("alice1 session");
    let original_token = original_session.token.clone();

    // 1. Secret hygiene: argv password flags / positionals rejected without echoing secrets.
    for bad_args in [
        vec!["--profile", "alice1", "change-password", "--password", "leak-secret-1"],
        vec!["--profile", "alice1", "change-password", "--current-password=leak-secret-1"],
        vec!["--profile", "alice1", "change-password", "--new-password", "leak-secret-1"],
        vec!["--profile", "alice1", "change-password", "leak-secret-1"],
    ] {
        let out = srv.cmd().args(&bad_args).output().await.unwrap();
        assert!(!out.status.success(), "expected failure for {bad_args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("leak-secret-1"),
            "secret leaked in stderr for {bad_args:?}: {stderr}"
        );
    }

    // Missing passwords in non-TTY fails cleanly.
    let missing_pw = srv
        .cmd()
        .args(["--profile", "alice1", "change-password"])
        .output()
        .await
        .unwrap();
    assert!(!missing_pw.status.success());
    assert!(String::from_utf8_lossy(&missing_pw.stderr).contains("missing current password"));

    // Malformed single-line `--password-stdin` fails cleanly without echoing the secret.
    let mut bad_stdin = srv
        .cmd()
        .args(["--profile", "alice1", "change-password", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = bad_stdin.stdin.take().unwrap();
        stdin.write_all(b"only-one-secret-line\n").await.unwrap();
    }
    let bad_stdin_out = bad_stdin.wait_with_output().await.unwrap();
    assert!(!bad_stdin_out.status.success());
    let bad_stdin_err = String::from_utf8_lossy(&bad_stdin_out.stderr);
    assert!(bad_stdin_err.contains("exactly two lines"));
    assert!(!bad_stdin_err.contains("only-one-secret-line"));

    // Wrong current password fails with 403 (invalid_current_password) and preserves the local profile/session.
    for logout_all in [false, true] {
        let mut args = vec!["--profile", "alice1", "change-password", "--password-stdin"];
        if logout_all {
            args.push("--logout-all");
        }
        let mut wrong_cur = srv
            .cmd()
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = wrong_cur.stdin.take().unwrap();
            stdin
                .write_all(format!("wrong-current-pass\n{NEW_PASSWORD_1}\n").as_bytes())
                .await
                .unwrap();
        }
        let wrong_cur_out = wrong_cur.wait_with_output().await.unwrap();
        assert!(!wrong_cur_out.status.success());
        let wrong_cur_err = String::from_utf8_lossy(&wrong_cur_out.stderr);
        assert!(
            wrong_cur_err.contains("403") && wrong_cur_err.contains("invalid_current_password"),
            "expected 403 invalid_current_password (logout_all={logout_all}), got: {wrong_cur_err}"
        );
        let kept_session =
            messenger_server::cli::session::load_session(srv.config_dir.path(), "alice1")
                .unwrap()
                .expect("local profile must not be deleted on wrong current password");
        assert_eq!(kept_session.token, original_token);
    }
    let still_me = srv.run_json(&["--profile", "alice1", "whoami"]).await;
    assert_eq!(still_me["user"]["username"], "alice");

    // Weak new password is rejected before hitting the server.
    let mut weak_new = srv
        .cmd()
        .args(["--profile", "alice1", "change-password", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = weak_new.stdin.take().unwrap();
        stdin
            .write_all(format!("{TEST_PASSWORD}\nshort\n").as_bytes())
            .await
            .unwrap();
    }
    let weak_new_out = weak_new.wait_with_output().await.unwrap();
    assert!(!weak_new_out.status.success());
    assert!(String::from_utf8_lossy(&weak_new_out.stderr).contains("at least 8"));

    // 2. Default `change-password` (`keep_current_session: true`) via `--password-stdin`:
    //    rotates local token atomically into 0600 profile file and revokes other sessions.
    let mut cp_rotate = srv
        .cmd()
        .args([
            "--json",
            "--profile",
            "alice1",
            "change-password",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = cp_rotate.stdin.take().unwrap();
        stdin
            .write_all(format!("{TEST_PASSWORD}\n{NEW_PASSWORD_1}\n").as_bytes())
            .await
            .unwrap();
    }
    let cp_rotate_out = cp_rotate.wait_with_output().await.unwrap();
    assert!(
        cp_rotate_out.status.success(),
        "change-password rotate failed: {}",
        String::from_utf8_lossy(&cp_rotate_out.stderr)
    );
    let rotate_stdout = String::from_utf8(cp_rotate_out.stdout).unwrap();
    let rotate_stderr = String::from_utf8(cp_rotate_out.stderr).unwrap();
    let rotate_json: Value = serde_json::from_str(&rotate_stdout).unwrap();
    assert_eq!(rotate_json["password_changed"], true);
    assert_eq!(rotate_json["session_rotated"], true);
    assert_eq!(rotate_json["local_session_removed"], false);
    assert_eq!(rotate_json["revoked_sessions"], 2);
    assert!(
        rotate_json.get("token").is_none(),
        "change-password --json must never emit raw token"
    );

    let rotated_session =
        messenger_server::cli::session::load_session(srv.config_dir.path(), "alice1")
            .unwrap()
            .expect("alice1 session after rotation");
    assert_ne!(rotated_session.token, original_token);

    // Ensure neither passwords nor old/new tokens leaked to stdout or stderr.
    for secret in [
        TEST_PASSWORD,
        NEW_PASSWORD_1,
        original_token.as_str(),
        rotated_session.token.as_str(),
    ] {
        assert!(!rotate_stdout.contains(secret), "secret leaked in stdout");
        assert!(!rotate_stderr.contains(secret), "secret leaked in stderr");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let session_path = srv.config_dir.path().join("sessions").join("alice1.json");
        let mode = std::fs::metadata(&session_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Rotated alice1 session works immediately; alice2 was revoked.
    let me = srv.run_json(&["--profile", "alice1", "whoami"]).await;
    assert_eq!(me["user"]["username"], "alice");
    let alice1_sessions = srv.run_json(&["--profile", "alice1", "sessions"]).await;
    assert_eq!(alice1_sessions["sessions"].as_array().unwrap().len(), 1);

    let alice2_dead = srv
        .cmd()
        .args(["--profile", "alice2", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!alice2_dead.status.success());
    assert!(String::from_utf8_lossy(&alice2_dead.stderr).contains("401"));

    // Old password fails on login; NEW_PASSWORD_1 succeeds.
    let old_login = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "alice3",
            "login",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(!old_login.status.success());
    assert!(String::from_utf8_lossy(&old_login.stderr).contains("401"));

    let new_login = srv
        .cmd()
        .env("MESSENGER_PASSWORD", NEW_PASSWORD_1)
        .args([
            "--json",
            "--server",
            &srv.base_url,
            "--profile",
            "alice3",
            "login",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(new_login.status.success());

    // 3. `change-password --logout-all` via `--current-password-file` & `--new-password-file`:
    //    revokes ALL sessions including current and removes local profile.
    let pw_tmp = TempDir::new().unwrap();
    let cur_file = pw_tmp.path().join("cur.pw");
    let new_file = pw_tmp.path().join("new.pw");
    std::fs::write(&cur_file, format!("{NEW_PASSWORD_1}\n")).unwrap();
    std::fs::write(&new_file, format!("{NEW_PASSWORD_2}\r\n")).unwrap();

    #[cfg(unix)]
    {
        let link_file = pw_tmp.path().join("cur_link.pw");
        std::os::unix::fs::symlink(&cur_file, &link_file).unwrap();
        let sym_out = srv
            .cmd()
            .args([
                "--profile",
                "alice1",
                "change-password",
                "--current-password-file",
                link_file.to_str().unwrap(),
                "--new-password-file",
                new_file.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        assert!(!sym_out.status.success());
        assert!(String::from_utf8_lossy(&sym_out.stderr).contains("regular file"));
    }

    let logout_all_cp = srv
        .run_json(&[
            "--profile",
            "alice1",
            "change-password",
            "--logout-all",
            "--current-password-file",
            cur_file.to_str().unwrap(),
            "--new-password-file",
            new_file.to_str().unwrap(),
        ])
        .await;
    assert_eq!(logout_all_cp["password_changed"], true);
    assert_eq!(logout_all_cp["session_rotated"], false);
    assert_eq!(logout_all_cp["local_session_removed"], true);
    assert_eq!(logout_all_cp["revoked_sessions"], 2);
    assert!(logout_all_cp.get("token").is_none());

    assert!(
        !srv.config_dir
            .path()
            .join("sessions")
            .join("alice1.json")
            .exists()
    );
    let alice3_dead = srv
        .cmd()
        .args(["--profile", "alice3", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!alice3_dead.status.success());
    assert!(String::from_utf8_lossy(&alice3_dead.stderr).contains("401"));

    // 4. Sign in with NEW_PASSWORD_2 and test env-var path (`MESSENGER_CURRENT_PASSWORD` / `MESSENGER_NEW_PASSWORD`) in human mode.
    let relogin2 = srv
        .cmd()
        .env("MESSENGER_PASSWORD", NEW_PASSWORD_2)
        .args([
            "--server",
            &srv.base_url,
            "--profile",
            "alice1",
            "login",
            "alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(relogin2.status.success());

    let env_cp = srv
        .cmd()
        .env("MESSENGER_CURRENT_PASSWORD", NEW_PASSWORD_2)
        .env("MESSENGER_NEW_PASSWORD", NEW_PASSWORD_3)
        .args(["--profile", "alice1", "change-password"])
        .output()
        .await
        .unwrap();
    assert!(
        env_cp.status.success(),
        "env change-password failed: {}",
        String::from_utf8_lossy(&env_cp.stderr)
    );
    let env_stdout = String::from_utf8(env_cp.stdout).unwrap();
    assert!(env_stdout.contains("Password changed for @alice"));
    assert!(env_stdout.contains("session rotated"));
    assert!(!env_stdout.contains(NEW_PASSWORD_2));
    assert!(!env_stdout.contains(NEW_PASSWORD_3));
    srv.run_json(&["--profile", "alice1", "whoami"]).await;
}

#[tokio::test]
async fn cli_admin_revoke_sessions_disconnects_ws_and_isolates_admin_token() {
    let srv = CliTestServer::start().await;

    let alice_reg = srv
        .run_json(&[
            "--server",
            &srv.base_url,
            "--profile",
            "alice1",
            "register",
            "alice",
        ])
        .await;
    let alice_id = alice_reg["user"]["id"].as_str().unwrap().to_string();

    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice2",
        "login",
        "alice",
    ])
    .await;
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "bob",
        "register",
        "bob",
    ])
    .await;

    // Start a live WebSocket `watch` process for alice1 and wait for Connected.
    let mut alice_watch = srv
        .cmd()
        .args(["--json", "--profile", "alice1", "watch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alice watch");
    let mut watch_lines = BufReader::new(alice_watch.stdout.take().unwrap()).lines();
    let conn_line = tokio::time::timeout(Duration::from_secs(5), watch_lines.next_line())
        .await
        .expect("timeout waiting for alice connected")
        .unwrap()
        .unwrap();
    let conn: Value = serde_json::from_str(&conn_line).unwrap();
    assert_eq!(conn["type"], "connected");

    // 1. Error cases: missing ADMIN_TOKEN, wrong ADMIN_TOKEN, argv --admin-token, invalid target, 404 user.
    let no_token = srv
        .cmd()
        .args(["--server", &srv.base_url, "admin", "revoke-sessions", "@alice"])
        .output()
        .await
        .unwrap();
    assert!(!no_token.status.success());
    assert!(String::from_utf8_lossy(&no_token.stderr).contains("missing admin token"));

    let wrong_token = srv
        .cmd()
        .env("ADMIN_TOKEN", "wrong-admin-token")
        .args(["--server", &srv.base_url, "admin", "revoke-sessions", "@alice"])
        .output()
        .await
        .unwrap();
    assert!(!wrong_token.status.success());
    assert!(String::from_utf8_lossy(&wrong_token.stderr).contains("401"));

    let argv_token = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "admin",
            "revoke-sessions",
            "@alice",
            "--admin-token",
            ADMIN_TOKEN,
        ])
        .output()
        .await
        .unwrap();
    assert!(!argv_token.status.success());
    assert!(!String::from_utf8_lossy(&argv_token.stderr).contains(ADMIN_TOKEN));

    let bad_target = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--server", &srv.base_url, "admin", "revoke-sessions", "../evil"])
        .output()
        .await
        .unwrap();
    assert!(!bad_target.status.success());
    assert!(String::from_utf8_lossy(&bad_target.stderr).contains("invalid user target"));

    // Dot-segment path traversal targets (`..`, `@..`, `.`, `@.`) MUST fail locally before any network request.
    let traversal_guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let traversal_addr = traversal_guard.local_addr().unwrap();
    let traversal_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let traversal_flag = traversal_seen.clone();
    let traversal_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = traversal_guard.accept().await {
            traversal_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    for bad in ["..", "@..", ".", "@."] {
        let out = srv
            .cmd()
            .env("ADMIN_TOKEN", ADMIN_TOKEN)
            .args([
                "--server",
                &format!("http://{traversal_addr}"),
                "admin",
                "revoke-sessions",
                bad,
            ])
            .output()
            .await
            .unwrap();
        assert!(
            !out.status.success(),
            "expected admin revoke-sessions {bad:?} to fail locally"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid user target"),
            "unexpected stderr for {bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(
        !traversal_seen.load(std::sync::atomic::Ordering::SeqCst),
        "admin revoke-sessions made a network request for a dot-segment traversal target"
    );
    traversal_task.abort();

    let unknown_user = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--server", &srv.base_url, "admin", "revoke-sessions", "@nobody"])
        .output()
        .await
        .unwrap();
    assert!(!unknown_user.status.success());
    assert!(String::from_utf8_lossy(&unknown_user.stderr).contains("404"));

    // 2. Omitting --server MUST NOT send ADMIN_TOKEN to a profile's saved server_url.
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy.local_addr().unwrap();
    let decoy_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let decoy_flag = decoy_seen.clone();
    let decoy_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = decoy.accept().await {
            decoy_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let rogue_session = messenger_server::cli::session::SavedSession {
        server_url: format!("http://{decoy_addr}"),
        token: "unused-token".into(),
        user: messenger_server::models::User {
            id: Uuid::new_v4(),
            username: "rogue".into(),
            created_at: messenger_server::models::utc_now_micros(),
        },
    };
    messenger_server::cli::session::save_session(srv.config_dir.path(), "rogue", &rogue_session)
        .unwrap();
    let _ = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--profile", "rogue", "admin", "revoke-sessions", "@alice"])
        .output()
        .await
        .unwrap();
    assert!(
        !decoy_seen.load(std::sync::atomic::Ordering::SeqCst),
        "admin revoke-sessions leaked ADMIN_TOKEN to profile server_url"
    );
    decoy_task.abort();

    // 3. Revoke @alice via ADMIN_TOKEN env -> revokes both sessions and disconnects WS.
    let revoke_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args([
            "--json",
            "--server",
            &srv.base_url,
            "admin",
            "revoke-sessions",
            "@alice",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        revoke_out.status.success(),
        "admin revoke-sessions failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    let revoke_json: Value = serde_json::from_slice(&revoke_out.stdout).unwrap();
    assert_eq!(revoke_json["user_id"], alice_id);
    assert_eq!(revoke_json["revoked_sessions"], 2);
    assert_eq!(revoke_json["disconnected_ws"], 1);

    // Live WebSocket watch process should disconnect promptly.
    let watch_exit = tokio::time::timeout(Duration::from_secs(5), alice_watch.wait())
        .await
        .expect("timed out waiting for alice watch to disconnect after admin revoke")
        .expect("wait alice watch");
    let _ = watch_exit;

    // Both alice sessions are unauthorized; bob is unaffected.
    for prof in ["alice1", "alice2"] {
        let out = srv
            .cmd()
            .args(["--profile", prof, "whoami"])
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("401"));
    }
    let bob_me = srv.run_json(&["--profile", "bob", "whoami"]).await;
    assert_eq!(bob_me["user"]["username"], "bob");

    // 4. Re-login alice1 and revoke by user UUID using --admin-token-stdin (human output).
    srv.run_json(&[
        "--server",
        &srv.base_url,
        "--profile",
        "alice1",
        "login",
        "alice",
    ])
    .await;

    let mut stdin_revoke = srv
        .cmd()
        .args([
            "--server",
            &srv.base_url,
            "admin",
            "revoke-sessions",
            &alice_id,
            "--admin-token-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = stdin_revoke.stdin.take().unwrap();
        stdin
            .write_all(format!("{ADMIN_TOKEN}\n").as_bytes())
            .await
            .unwrap();
    }
    let stdin_out = stdin_revoke.wait_with_output().await.unwrap();
    assert!(
        stdin_out.status.success(),
        "admin revoke-sessions via stdin failed: {}",
        String::from_utf8_lossy(&stdin_out.stderr)
    );
    let human = String::from_utf8(stdin_out.stdout).unwrap();
    assert!(human.contains(&alice_id), "got: {human}");
    assert!(human.contains("Revoked sessions:        1"), "got: {human}");
    assert!(
        human.contains("Disconnected WebSockets: 0"),
        "got: {human}"
    );
    assert!(!human.contains(ADMIN_TOKEN));

    let alice1_dead = srv
        .cmd()
        .args(["--profile", "alice1", "whoami"])
        .output()
        .await
        .unwrap();
    assert!(!alice1_dead.status.success());
    assert!(String::from_utf8_lossy(&alice1_dead.stderr).contains("401"));

    // 5. Full PostgreSQL <-> db-engine parity audit remains 100% in sync.
    let audit_out = srv
        .cmd()
        .env("ADMIN_TOKEN", ADMIN_TOKEN)
        .args(["--json", "--server", &srv.base_url, "admin", "audit"])
        .output()
        .await
        .unwrap();
    assert!(audit_out.status.success());
    let audit: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit["in_sync"], true);
}

#[tokio::test]
async fn cli_revoke_self_deletes_profile_from_json_without_set_cookie() {
    use axum::Json;
    use axum::extract::Path as AxumPath;
    use axum::http::header::SET_COOKIE;
    use axum::response::IntoResponse;
    use axum::routing::delete;
    use serde_json::json;

    let self_id = Uuid::new_v4();
    let other_id = Uuid::new_v4();

    let app = axum::Router::new().route(
        "/api/v1/sessions/{id}",
        delete(move |AxumPath(id): AxumPath<Uuid>| async move {
            if id == self_id {
                // No Set-Cookie header at all — CLI must rely on JSON `revoked_current`.
                (
                    axum::http::StatusCode::OK,
                    Json(json!({ "revoked_current": true })),
                )
                    .into_response()
            } else {
                // Even if a Set-Cookie clear header is present, `revoked_current: false` must win.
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
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let config_dir = TempDir::new().unwrap();
    let saved = messenger_server::cli::session::SavedSession {
        server_url: format!("http://{addr}"),
        token: "cli-test-token".into(),
        user: messenger_server::models::User {
            id: Uuid::new_v4(),
            username: "alice".into(),
            created_at: messenger_server::models::utc_now_micros(),
        },
    };
    messenger_server::cli::session::save_session(config_dir.path(), "alice", &saved).unwrap();
    let profile_path = config_dir.path().join("sessions").join("alice.json");
    assert!(profile_path.exists());

    // 1. Revoking another session (revoked_current: false, even with Set-Cookie) keeps local profile.
    let other_out = Command::new(env!("CARGO_BIN_EXE_messenger"))
        .env_remove("MESSENGER_SERVER_URL")
        .env_remove("MESSENGER_PROFILE")
        .env_remove("MESSENGER_CA_CERT")
        .arg("--config-dir")
        .arg(config_dir.path())
        .args([
            "--json",
            "--profile",
            "alice",
            "sessions",
            "revoke",
            &other_id.to_string(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        other_out.status.success(),
        "revoke other failed: {}",
        String::from_utf8_lossy(&other_out.stderr)
    );
    let other_json: Value = serde_json::from_slice(&other_out.stdout).unwrap();
    assert_eq!(other_json["revoked"], true);
    assert_eq!(other_json["revoked_current"], false);
    assert_eq!(other_json["local_session_removed"], false);
    assert!(
        profile_path.exists(),
        "local profile must remain when JSON revoked_current is false"
    );

    // 2. Self-revocation (revoked_current: true, NO Set-Cookie header) deletes local profile.
    let self_out = Command::new(env!("CARGO_BIN_EXE_messenger"))
        .env_remove("MESSENGER_SERVER_URL")
        .env_remove("MESSENGER_PROFILE")
        .env_remove("MESSENGER_CA_CERT")
        .arg("--config-dir")
        .arg(config_dir.path())
        .args([
            "--json",
            "--profile",
            "alice",
            "sessions",
            "revoke",
            &self_id.to_string(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        self_out.status.success(),
        "revoke self failed: {}",
        String::from_utf8_lossy(&self_out.stderr)
    );
    let self_json: Value = serde_json::from_slice(&self_out.stdout).unwrap();
    assert_eq!(self_json["revoked"], true);
    assert_eq!(self_json["revoked_current"], true);
    assert_eq!(self_json["local_session_removed"], true);
    assert!(
        !profile_path.exists(),
        "local profile must be deleted when JSON revoked_current is true without Set-Cookie"
    );

    server_task.abort();
}

