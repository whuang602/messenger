mod admin;
mod attachments;
mod auth;
mod conversations;
mod e2ee;
mod extractors;
mod messages;
mod rate_limit;
mod state;
pub mod ws;

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG,
    HeaderName, IF_NONE_MATCH, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY, VARY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::services::ServeFile;
use tower_http::trace::TraceLayer;

use crate::error::AppError;
use crate::models::{MAX_ENCRYPTED_BLOB_BYTES, MAX_IMAGE_BYTES};

pub use admin::{AdminAuth, AdminRevokeSessionsResponse, ReencryptRequest};
pub use auth::{
    AuthResponse, ChangePasswordResponse, LogoutAllResponse, RevokeSessionResponse,
    SESSION_TTL_DAYS, SessionsListResponse, UsersListResponse, WsTicketResponse,
};
pub use conversations::ConversationsListResponse;
pub use e2ee::{
    E2eeBackupDeleteResponse, E2eeBackupResponse, E2eeBundlesResponse, E2eeDevicesResponse,
    E2eeIdentityResponse, EnvelopesBackfillResponse, EnvelopesListResponse, EpochRotationResponse,
};
pub use extractors::{
    AuthContext, extract_bearer_token, extract_cookie_token, verify_cookie_csrf,
};
pub use messages::{MessagesListResponse, SendMessageInput};
pub use state::{
    AppState, DEFAULT_SESSION_TOUCH_INTERVAL, HEADER_X_AUTH_MODE, SESSION_COOKIE_NAME,
};

/// HTTP request timeouts (mitigates slow-body Slowloris).
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// Body limit for `PUT /api/v1/e2ee/backup` (2 MiB raw ciphertext ≈ 2.67 MiB base64 + JSON framing).
const E2EE_BACKUP_HTTP_BODY_LIMIT: usize = 3 * 1024 * 1024;
/// Body limit for `POST .../e2ee/epochs` and `POST .../e2ee/envelopes` (up to 2,048 envelopes).
const E2EE_ENVELOPES_HTTP_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Body limit for `POST /api/v1/messages` (accommodates 32 KiB worst-case JSON-escaped E2EE bodies).
const MESSAGE_HTTP_BODY_LIMIT: usize = 128 * 1024;

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";
const TLS_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

pub(super) const HEADER_X_FILENAME: HeaderName = HeaderName::from_static("x-filename");
pub(super) const HEADER_X_CONTENT_SHA256: HeaderName = HeaderName::from_static("x-content-sha256");

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, None, None)
}

pub fn build_router_with_cors(state: AppState, allowed_origins: Option<&[String]>) -> Router {
    build_router_with_options(state, allowed_origins, None)
}

pub fn build_router_with_options(
    mut state: AppState,
    allowed_origins: Option<&[String]>,
    static_dir: Option<&FsPath>,
) -> Router {
    if state.allowed_origins.is_none()
        && let Some(origins) = allowed_origins
        && !origins.is_empty()
    {
        state = state.with_allowed_origins(Some(origins.to_vec()));
    }
    let cors = build_cors_layer(allowed_origins);
    let trace = TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
        tracing::info_span!(
            "http_request",
            method = %request.method(),
            path = %request.uri().path(),
        )
    });

    let mut router = Router::new()
        .route("/health", get(auth::health))
        .route("/ws", get(ws::ws_handler))
        .route("/api/v1/users/register", post(auth::register_user))
        .route("/api/v1/auth/login", post(auth::login_user))
        .route("/api/v1/auth/logout", post(auth::logout_user))
        .route("/api/v1/auth/logout-all", post(auth::logout_all))
        .route("/api/v1/auth/change-password", post(auth::change_password))
        .route("/api/v1/auth/ws-ticket", post(auth::create_ws_ticket))
        .route("/api/v1/sessions", get(auth::list_sessions))
        .route("/api/v1/sessions/{id}", delete(auth::revoke_session))
        .route("/api/v1/users/me", get(auth::get_me))
        .route("/api/v1/users", get(auth::list_users))
        .route("/api/v1/e2ee/identity", put(e2ee::put_identity))
        .route("/api/v1/e2ee/users/{id}/bundle", get(e2ee::get_user_bundle))
        .route("/api/v1/e2ee/bundles", post(e2ee::batch_get_bundles))
        .route(
            "/api/v1/e2ee/devices",
            post(e2ee::register_device).get(e2ee::list_my_devices),
        )
        .route(
            "/api/v1/e2ee/devices/{device_id}",
            get(e2ee::get_device).delete(e2ee::revoke_device),
        )
        .route(
            "/api/v1/e2ee/backup",
            put(e2ee::put_backup)
                .layer(DefaultBodyLimit::max(E2EE_BACKUP_HTTP_BODY_LIMIT))
                .get(e2ee::get_backup)
                .delete(e2ee::delete_backup),
        )
        .route(
            "/api/v1/conversations",
            get(conversations::list_conversations),
        )
        .route(
            "/api/v1/conversations/direct",
            post(conversations::create_direct_conversation),
        )
        .route(
            "/api/v1/conversations/group",
            post(conversations::create_group_conversation),
        )
        .route(
            "/api/v1/conversations/{id}",
            patch(conversations::update_conversation),
        )
        .route(
            "/api/v1/conversations/{id}/members",
            post(conversations::add_conversation_member),
        )
        .route(
            "/api/v1/conversations/{id}/members/{user_id}",
            delete(conversations::remove_conversation_member),
        )
        .route(
            "/api/v1/conversations/{id}/messages",
            get(messages::list_conversation_messages),
        )
        .route(
            "/api/v1/conversations/{id}/read",
            post(conversations::mark_conversation_read_http),
        )
        .route(
            "/api/v1/conversations/{id}/e2ee/epochs",
            post(e2ee::create_conversation_epoch)
                .layer(DefaultBodyLimit::max(E2EE_ENVELOPES_HTTP_BODY_LIMIT)),
        )
        .route(
            "/api/v1/conversations/{id}/e2ee/envelopes",
            post(e2ee::backfill_conversation_envelopes)
                .layer(DefaultBodyLimit::max(E2EE_ENVELOPES_HTTP_BODY_LIMIT))
                .get(e2ee::list_conversation_envelopes),
        )
        .route(
            "/api/v1/conversations/{id}/images",
            post(attachments::upload_conversation_image)
                .layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1)),
        )
        .route(
            "/api/v1/conversations/{id}/blobs",
            post(attachments::upload_conversation_blob)
                .layer(DefaultBodyLimit::max(MAX_ENCRYPTED_BLOB_BYTES + 1)),
        )
        .route(
            "/api/v1/attachments/{id}",
            get(attachments::download_attachment),
        )
        .route(
            "/api/v1/messages",
            post(messages::send_message_http).layer(DefaultBodyLimit::max(MESSAGE_HTTP_BODY_LIMIT)),
        )
        .route(
            "/api/v1/storage/validation",
            get(admin::get_storage_validation),
        )
        .route("/api/v1/storage/audit", post(admin::run_storage_audit))
        .route(
            "/api/v1/storage/reencrypt",
            post(admin::run_storage_reencrypt).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/api/v1/admin/users/{id}/revoke-sessions",
            post(admin::revoke_user_sessions),
        );

    if let Some(dir) = static_dir {
        let canonical_root = std::fs::canonicalize(dir).ok().map(Arc::new);

        router = router
            .route("/api", any(api_not_found))
            .route("/api/", any(api_not_found))
            .route("/api/{*path}", any(api_not_found))
            .fallback(move |req: Request<Body>| {
                let root = canonical_root.clone();
                async move { serve_static_request(root, req).await }
            });
    }

    router
        .layer(middleware::from_fn(add_request_timeout))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            add_security_headers,
        ))
        .layer(cors)
        .layer(trace)
        .with_state(state)
}

async fn api_not_found() -> AppError {
    AppError::NotFound("endpoint not found".into())
}

async fn add_request_timeout(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/ws" {
        return next.run(req).await;
    }
    let timeout = if path.ends_with("/images")
        || path.ends_with("/blobs")
        || path == "/api/v1/e2ee/backup"
        || path == "/api/v1/storage/reencrypt"
    {
        HTTP_UPLOAD_TIMEOUT
    } else {
        HTTP_REQUEST_TIMEOUT
    };
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(response) => response,
        Err(_) => AppError::RequestTimeout("request timed out".into()).into_response(),
    }
}

async fn add_security_headers(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    insert_header_if_absent(
        headers,
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    insert_header_if_absent(
        headers,
        REFERRER_POLICY,
        HeaderValue::from_static("strict-origin"),
    );
    insert_header_if_absent(headers, X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let csp = if state.tls_enabled {
        TLS_CSP
    } else {
        DEFAULT_CSP
    };
    insert_header_if_absent(
        headers,
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    if state.tls_enabled {
        insert_header_if_absent(
            headers,
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if is_api {
        insert_header_if_absent(
            headers,
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    response
}

async fn serve_static_request(canonical_root: Option<Arc<PathBuf>>, req: Request<Body>) -> Response {
    if *req.method() != Method::GET && *req.method() != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(root) = canonical_root else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let raw_path = req.uri().path().to_string();
    let is_hashed_asset_req = raw_path.starts_with("/assets/");
    let root_for_resolve = Arc::clone(&root);
    let (target, has_br, has_gz) = match tokio::task::spawn_blocking(move || {
        let target = resolve_safe_static_target(&root_for_resolve, &raw_path)?;
        let has_br = has_safe_precompressed_sibling(&root_for_resolve, &target, "br");
        let has_gz = has_safe_precompressed_sibling(&root_for_resolve, &target, "gz");
        Ok::<_, StatusCode>((target, has_br, has_gz))
    })
    .await
    {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(status)) => return status.into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "static path resolution task panicked");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let is_immutable_asset = is_hashed_asset_req
        && target
            .strip_prefix(&*root)
            .ok()
            .is_some_and(|rel| rel.starts_with("assets"));

    let mut svc = ServeFile::new(target);
    if has_br {
        svc = svc.precompressed_br();
    }
    if has_gz {
        svc = svc.precompressed_gzip();
    }

    match svc.try_call(req).await {
        Ok(resp) => {
            let mut resp = resp.into_response();
            if has_br || has_gz {
                insert_header_if_absent(
                    resp.headers_mut(),
                    VARY,
                    HeaderValue::from_static("Accept-Encoding"),
                );
            }
            if is_immutable_asset
                && (resp.status().is_success() || resp.status() == StatusCode::NOT_MODIFIED)
            {
                resp.headers_mut().insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
            }
            resp
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to serve static file");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Returns true iff `<canonical_target>.<ext>` exists as a regular file whose
/// canonical path stays strictly inside `canonical_root` (blocking escaped symlinks),
/// whose mtime is at least as new as `canonical_target`, and `canonical_target` has
/// a compressible web asset extension.
fn has_safe_precompressed_sibling(
    canonical_root: &FsPath,
    canonical_target: &FsPath,
    ext: &str,
) -> bool {
    let Some(target_ext) = canonical_target.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !matches!(
        target_ext.to_ascii_lowercase().as_str(),
        "js" | "mjs" | "css" | "html" | "svg" | "json" | "txt" | "wasm"
    ) {
        return false;
    }
    let Ok(target_mtime) = std::fs::metadata(canonical_target).and_then(|m| m.modified()) else {
        return false;
    };
    let mut os = canonical_target.as_os_str().to_os_string();
    os.push(".");
    os.push(ext);
    let candidate = PathBuf::from(os);
    if std::fs::symlink_metadata(&candidate).is_err() {
        return false;
    }
    let Ok(resolved) = std::fs::canonicalize(&candidate) else {
        return false;
    };
    if !resolved.starts_with(canonical_root) || !resolved.is_file() {
        return false;
    }
    std::fs::metadata(&resolved)
        .and_then(|m| m.modified())
        .is_ok_and(|sibling_mtime| sibling_mtime >= target_mtime)
}

fn resolve_safe_static_target(
    canonical_root: &FsPath,
    raw_uri_path: &str,
) -> Result<PathBuf, StatusCode> {
    let decoded = percent_decode_path(raw_uri_path).ok_or(StatusCode::BAD_REQUEST)?;
    let trimmed = decoded.trim_start_matches('/');

    let mut candidate = canonical_root.to_path_buf();
    let mut has_segments = false;

    if !trimmed.is_empty() {
        for segment in trimmed.split('/') {
            if segment.is_empty() {
                continue;
            }
            if segment == "."
                || segment == ".."
                || segment.starts_with('.')
                || segment.contains('\\')
                || segment.contains('\0')
                || segment.chars().any(char::is_control)
            {
                return Err(StatusCode::NOT_FOUND);
            }
            candidate.push(segment);
            has_segments = true;

            if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                && meta.file_type().is_symlink()
            {
                let canonical_step =
                    std::fs::canonicalize(&candidate).map_err(|_| StatusCode::NOT_FOUND)?;
                if !canonical_step.starts_with(canonical_root) {
                    return Err(StatusCode::NOT_FOUND);
                }
            }
        }
    }

    if has_segments {
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => {
                let canonical_target =
                    std::fs::canonicalize(&candidate).map_err(|_| StatusCode::NOT_FOUND)?;
                if !canonical_target.starts_with(canonical_root) {
                    return Err(StatusCode::NOT_FOUND);
                }
                if canonical_target.is_file() {
                    return Ok(canonical_target);
                }
                if canonical_target.is_dir() {
                    let dir_index = canonical_target.join("index.html");
                    if let Ok(canonical_dir_index) = std::fs::canonicalize(&dir_index)
                        && canonical_dir_index.starts_with(canonical_root)
                        && canonical_dir_index.is_file()
                    {
                        return Ok(canonical_dir_index);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Fall through to SPA index.html for client-side routes.
            }
            Err(_) => return Err(StatusCode::NOT_FOUND),
        }
    }

    let root_index = canonical_root.join("index.html");
    let canonical_index = std::fs::canonicalize(&root_index).map_err(|_| StatusCode::NOT_FOUND)?;
    if !canonical_index.starts_with(canonical_root) || !canonical_index.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(canonical_index)
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = decode_hex_nibble(bytes[i + 1])?;
            let lo = decode_hex_nibble(bytes[i + 2])?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 {
                return None;
            }
            out.push(decoded_byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn insert_header_if_absent(headers: &mut HeaderMap, name: HeaderName, value: HeaderValue) {
    if !headers.contains_key(&name) {
        headers.insert(name, value);
    }
}

fn build_cors_layer(allowed_origins: Option<&[String]>) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            IF_NONE_MATCH,
            HEADER_X_FILENAME,
            HEADER_X_AUTH_MODE,
        ])
        .expose_headers([HEADER_X_CONTENT_SHA256, ETAG, CONTENT_DISPOSITION]);

    match allowed_origins {
        Some(origins) if !origins.is_empty() => {
            let parsed: Vec<HeaderValue> = origins
                .iter()
                .filter_map(|o| match crate::config::parse_and_normalize_origin(o) {
                    Ok(norm) => match norm.parse::<HeaderValue>() {
                        Ok(v) => Some(v),
                        Err(err) => {
                            tracing::error!(origin = %o, error = %err, "ignoring invalid CORS origin");
                            None
                        }
                    },
                    Err(err) => {
                        tracing::error!(origin = %o, error = %err, "ignoring invalid CORS origin");
                        None
                    }
                })
                .collect();
            base.allow_origin(AllowOrigin::list(parsed))
                .allow_credentials(true)
        }
        _ => base.allow_origin(Any),
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use crate::models::{User, utc_now_micros};

    use super::state::constant_time_token_eq;
    use super::*;

    #[test]
    fn constant_time_token_eq_compares_sha256_digests() {
        assert!(constant_time_token_eq("secret-admin-token", "secret-admin-token"));
        assert!(!constant_time_token_eq("secret-admin-token", "secret-admin-tokeN"));
        assert!(!constant_time_token_eq("short", "much-longer-token"));
        assert!(!constant_time_token_eq("", "non-empty"));
        assert!(constant_time_token_eq("", ""));
    }

    #[test]
    fn auth_and_ticket_debug_impls_redact_secrets() {
        let user = User {
            id: Uuid::new_v4(),
            username: "alice".into(),
            created_at: utc_now_micros(),
        };
        let auth_ctx = AuthContext {
            user: user.clone(),
            session_id: Uuid::new_v4(),
            token_hash: "super-secret-token-hash-value".into(),
            via_cookie: true,
        };
        let ctx_dbg = format!("{auth_ctx:?}");
        assert!(!ctx_dbg.contains("super-secret-token-hash-value"));
        assert!(ctx_dbg.contains("[REDACTED]"));

        let auth_resp = AuthResponse {
            user,
            token: "raw-super-secret-bearer-token".into(),
        };
        let auth_dbg = format!("{auth_resp:?}");
        assert!(!auth_dbg.contains("raw-super-secret-bearer-token"));
        assert!(auth_dbg.contains("[REDACTED]"));

        let ticket_resp = WsTicketResponse {
            ticket: "raw-super-secret-ws-ticket".into(),
            expires_in_seconds: 30,
        };
        let ticket_dbg = format!("{ticket_resp:?}");
        assert!(!ticket_dbg.contains("raw-super-secret-ws-ticket"));
        assert!(ticket_dbg.contains("[REDACTED]"));

        let query = ws::WsQuery {
            ticket: Some("raw-query-ticket-secret".into()),
        };
        let query_dbg = format!("{query:?}");
        assert!(!query_dbg.contains("raw-query-ticket-secret"));
        assert!(query_dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn static_precompressed_serving_and_symlink_escape_rejection() {
        use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING};

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("static");
        let assets = root.join("assets");
        std::fs::create_dir_all(&assets).expect("create assets");
        let js_path = assets.join("app.js");
        std::fs::write(&js_path, b"console.log('raw');").expect("write raw js");
        std::fs::write(assets.join("app.js.br"), b"fake-br-payload").expect("write br");
        std::fs::write(assets.join("app.js.gz"), b"fake-gz-payload").expect("write gz");

        // Plant an outside secret file and a symlinked `.br` sidecar inside static root.
        let outside_secret = dir.path().join("outside_secret.txt");
        std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").expect("write outside");
        let css_path = assets.join("style.css");
        std::fs::write(&css_path, b"body { color: red; }").expect("write css");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_secret, assets.join("style.css.br"))
            .expect("create escaped symlink");

        let canonical_root = Arc::new(std::fs::canonicalize(&root).expect("canonicalize"));

        // 1. Client accepting br + gzip receives .br with original Content-Type + Vary + immutable cache.
        let req_br = Request::builder()
            .uri("/assets/app.js")
            .header(ACCEPT_ENCODING, "gzip, br")
            .body(Body::empty())
            .unwrap();
        let resp_br = serve_static_request(Some(Arc::clone(&canonical_root)), req_br).await;
        assert_eq!(resp_br.status(), StatusCode::OK);
        assert_eq!(
            resp_br.headers().get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
            Some("br")
        );
        assert_eq!(
            resp_br.headers().get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert_eq!(
            resp_br.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );
        let br_bytes = axum::body::to_bytes(resp_br.into_body(), 1024).await.unwrap();
        assert_eq!(&br_bytes[..], b"fake-br-payload");

        // 2. Client accepting only gzip receives .gz.
        let req_gz = Request::builder()
            .uri("/assets/app.js")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let resp_gz = serve_static_request(Some(Arc::clone(&canonical_root)), req_gz).await;
        assert_eq!(resp_gz.status(), StatusCode::OK);
        assert_eq!(
            resp_gz.headers().get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_bytes = axum::body::to_bytes(resp_gz.into_body(), 1024).await.unwrap();
        assert_eq!(&gz_bytes[..], b"fake-gz-payload");

        // 3. Client sending no Accept-Encoding receives raw uncompressed file.
        let req_raw = Request::builder()
            .uri("/assets/app.js")
            .body(Body::empty())
            .unwrap();
        let resp_raw = serve_static_request(Some(Arc::clone(&canonical_root)), req_raw).await;
        assert_eq!(resp_raw.status(), StatusCode::OK);
        assert!(resp_raw.headers().get(CONTENT_ENCODING).is_none());
        let raw_bytes = axum::body::to_bytes(resp_raw.into_body(), 1024).await.unwrap();
        assert_eq!(&raw_bytes[..], b"console.log('raw');");

        // 4. Escaped `.br` symlink must be rejected and fall back safely to uncompressed file.
        #[cfg(unix)]
        {
            let req_esc = Request::builder()
                .uri("/assets/style.css")
                .header(ACCEPT_ENCODING, "br")
                .body(Body::empty())
                .unwrap();
            let resp_esc = serve_static_request(Some(Arc::clone(&canonical_root)), req_esc).await;
            assert_eq!(resp_esc.status(), StatusCode::OK);
            assert!(resp_esc.headers().get(CONTENT_ENCODING).is_none());
            let esc_bytes = axum::body::to_bytes(resp_esc.into_body(), 1024).await.unwrap();
            assert_eq!(&esc_bytes[..], b"body { color: red; }");
        }

        // 5. Conditional GET returning 304 Not Modified on /assets/* must preserve immutable Cache-Control.
        let req_initial = Request::builder()
            .uri("/assets/app.js")
            .header(ACCEPT_ENCODING, "br")
            .body(Body::empty())
            .unwrap();
        let resp_initial =
            serve_static_request(Some(Arc::clone(&canonical_root)), req_initial).await;
        let last_modified = resp_initial
            .headers()
            .get(axum::http::header::LAST_MODIFIED)
            .cloned()
            .expect("Last-Modified header on static asset");
        let req_304 = Request::builder()
            .uri("/assets/app.js")
            .header(ACCEPT_ENCODING, "br")
            .header(axum::http::header::IF_MODIFIED_SINCE, last_modified)
            .body(Body::empty())
            .unwrap();
        let resp_304 = serve_static_request(Some(Arc::clone(&canonical_root)), req_304).await;
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            resp_304.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );

        // 6. Stale `.br` sibling older than the source asset must be ignored in favor of raw bytes.
        let stale_js = assets.join("stale.js");
        let stale_br = assets.join("stale.js.br");
        std::fs::write(&stale_br, b"outdated-br-bytes").expect("write stale br");
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(&stale_js, b"console.log('fresh');").expect("write newer raw js");
        let req_stale = Request::builder()
            .uri("/assets/stale.js")
            .header(ACCEPT_ENCODING, "br")
            .body(Body::empty())
            .unwrap();
        let resp_stale = serve_static_request(Some(Arc::clone(&canonical_root)), req_stale).await;
        assert_eq!(resp_stale.status(), StatusCode::OK);
        assert!(
            resp_stale.headers().get(CONTENT_ENCODING).is_none(),
            "stale .br older than source asset must not be served"
        );
        let stale_bytes = axum::body::to_bytes(resp_stale.into_body(), 1024).await.unwrap();
        assert_eq!(&stale_bytes[..], b"console.log('fresh');");
    }
}
