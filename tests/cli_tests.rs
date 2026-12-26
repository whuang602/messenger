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
        let state = AppState::with_admin_token(store, Some(ADMIN_TOKEN.to_string()));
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
