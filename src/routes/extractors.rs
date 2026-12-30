use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, HeaderName, ORIGIN};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::User;

use super::state::{AppState, SESSION_COOKIE_NAME};

const HEADER_SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Maximum accepted byte length for bearer tokens, session cookies, and WS tickets.
const MAX_AUTH_TOKEN_BYTES: usize = 256;

pub struct AuthContext {
    pub user: User,
    pub session_id: Uuid,
    pub token_hash: String,
    pub via_cookie: bool,
}

impl std::fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthContext")
            .field("user", &self.user)
            .field("session_id", &self.session_id)
            .field("token_hash", &"[REDACTED]")
            .field("via_cookie", &self.via_cookie)
            .finish()
    }
}

fn single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    label: &str,
) -> Result<Option<&'a str>, AppError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AppError::Forbidden(format!("duplicate {label} header")));
    }
    let val = first
        .to_str()
        .map_err(|_| AppError::Forbidden(format!("invalid {label} header")))?;
    Ok(Some(val))
}

/// Strictly parses an `Authorization: Bearer <token>` header.
///
/// Returns `Ok(None)` only when no `Authorization` header is present at all.
/// Fails closed with `401 Unauthorized` on duplicate `Authorization` headers,
/// non-UTF8 bytes, non-`Bearer ` schemes, whitespace/control chars in the token,
/// empty tokens, or tokens exceeding 256 bytes so callers never fall back to
/// cookies or query tickets when `Authorization` was supplied.
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AppError::Unauthorized(
            "duplicate Authorization header".into(),
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| AppError::Unauthorized("invalid Authorization header".into()))?;
    let (scheme, token) = raw
        .split_once(' ')
        .ok_or_else(|| AppError::Unauthorized("invalid Authorization header".into()))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AppError::Unauthorized(
            "invalid Authorization header".into(),
        ));
    }
    if token.is_empty()
        || token.len() > MAX_AUTH_TOKEN_BYTES
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::Unauthorized(
            "invalid Authorization header".into(),
        ));
    }
    Ok(Some(token.to_string()))
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &bytes[start..end]
}

/// Strictly extracts the `messenger_session` cookie value across all `Cookie` headers.
///
/// Fails closed with `401 Unauthorized` if `messenger_session` appears more than once
/// (including empty or malformed duplicates), is empty, exceeds 256 bytes, is non-UTF8,
/// or contains whitespace or control characters.
pub fn extract_cookie_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut found: Option<String> = None;
    let target_name = SESSION_COOKIE_NAME.as_bytes();

    for header_val in headers.get_all(COOKIE) {
        for pair in header_val.as_bytes().split(|&b| b == b';') {
            let pair = trim_ows(pair);
            if pair.is_empty() {
                continue;
            }
            let Some(eq_idx) = pair.iter().position(|&b| b == b'=') else {
                if pair == target_name {
                    return Err(AppError::Unauthorized("invalid session cookie".into()));
                }
                continue;
            };
            let name = trim_ows(&pair[..eq_idx]);
            if name != target_name {
                continue;
            }
            if found.is_some() {
                return Err(AppError::Unauthorized(
                    "duplicate session cookie".into(),
                ));
            }
            let value_bytes = trim_ows(&pair[eq_idx + 1..]);
            let value = std::str::from_utf8(value_bytes)
                .map_err(|_| AppError::Unauthorized("invalid session cookie".into()))?;
            if value.is_empty()
                || value.len() > MAX_AUTH_TOKEN_BYTES
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(AppError::Unauthorized("invalid session cookie".into()));
            }
            found = Some(value.to_string());
        }
    }
    Ok(found)
}

/// Enforces origin-based CSRF protection on cookie-authenticated state-changing requests.
///
/// Bearer-authenticated clients (such as the native CLI) bypass this check because
/// browsers never attach `Authorization` headers automatically.
pub fn verify_cookie_csrf(
    method: &Method,
    headers: &HeaderMap,
    secure_cookies: bool,
    allowed_origins: Option<&[String]>,
) -> Result<(), AppError> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }

    let sec_fetch_site =
        if let Some(sfs_str) = single_header_str(headers, &HEADER_SEC_FETCH_SITE, "Sec-Fetch-Site")? {
            let normalized = sfs_str.trim().to_ascii_lowercase();
            if normalized == "cross-site" {
                return Err(AppError::Forbidden(
                    "cross-site cookie request rejected".into(),
                ));
            }
            Some(normalized)
        } else {
            None
        };

    let raw_origin = single_header_str(headers, &ORIGIN, "Origin")?.ok_or_else(|| {
        AppError::Forbidden("missing Origin header on cookie-authenticated request".into())
    })?;
    let origin = crate::config::parse_and_normalize_origin(raw_origin)
        .map_err(|_| AppError::Forbidden("invalid Origin header".into()))?;

    let host_header = single_header_str(headers, &HOST, "Host")?;

    // 1. Check explicitly allowlisted origins FIRST (permits same-site cross-origin
    //    deployments explicitly opted into via ALLOWED_ORIGINS).
    if let Some(allowlist) = allowed_origins {
        for allowed in allowlist {
            if let Ok(norm) = crate::config::parse_and_normalize_origin(allowed)
                && origin == norm
            {
                return Ok(());
            }
        }
    }

    // 2. Same-origin fallback derived from Host + effective transport scheme.
    //    Reject `Sec-Fetch-Site: same-site` here (only `same-origin`, `none`, or absent).
    let same_origin_sfs_ok = matches!(
        sec_fetch_site.as_deref(),
        None | Some("same-origin") | Some("none")
    );
    if same_origin_sfs_ok
        && let Some(host_val) = host_header
    {
        let host = host_val.trim();
        let expected_scheme = if secure_cookies { "https" } else { "http" };
        let candidate = format!("{expected_scheme}://{host}");
        if let Ok(same_origin) = crate::config::parse_and_normalize_origin(&candidate)
            && origin == same_origin
        {
            return Ok(());
        }
    }

    Err(AppError::Forbidden(
        "cross-origin cookie request rejected".into(),
    ))
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = extract_bearer_token(&parts.headers)? {
            let (user, session_id, token_hash, _expires_at, _last_seen_at) =
                state.authenticate_session(&token).await?;
            return Ok(AuthContext {
                user,
                session_id,
                token_hash,
                via_cookie: false,
            });
        }

        if let Some(token) = extract_cookie_token(&parts.headers)? {
            verify_cookie_csrf(
                &parts.method,
                &parts.headers,
                state.secure_cookies,
                state.allowed_origins.as_deref(),
            )?;
            let (user, session_id, token_hash, _expires_at, _last_seen_at) =
                state.authenticate_session(&token).await?;
            return Ok(AuthContext {
                user,
                session_id,
                token_hash,
                via_cookie: true,
            });
        }

        Err(AppError::Unauthorized(
            "missing Authorization: Bearer <token> or session cookie".into(),
        ))
    }
}

pub(super) struct ClientIp(pub(super) IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Ok(ClientIp(ip))
    }
}
