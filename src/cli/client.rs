use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async, connect_async_tls_with_config,
};
use uuid::Uuid;

use crate::crypto::ensure_rustls_provider;
use crate::models::{
    Conversation, ConversationSummary, Message, ReadCursor, SessionInfo, User, normalize_username,
};
use crate::routes::{
    AdminRevokeSessionsResponse, AuthResponse, ChangePasswordResponse, ConversationsListResponse,
    LogoutAllResponse, MessagesListResponse, SessionsListResponse, UsersListResponse,
};
use crate::storage::{AuditReport, ValidationStats};

pub type WsConnection = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
    pub postgres: String,
    pub custom_db_file_bytes: Option<u64>,
    pub online_users: usize,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub encryption_at_rest: bool,
    #[serde(default = "default_registration_mode")]
    pub registration_mode: String,
}

fn default_registration_mode() -> String {
    "open".to_string()
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: ApiErrorBody,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    code: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RevokeSessionResponse {
    revoked_current: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid server URL: {0}")]
    InvalidUrl(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("server error ({status} {code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },

    #[error("invalid server response: {0}")]
    Decode(String),

    #[error("websocket error: {0}")]
    WebSocket(String),
}

pub fn normalize_server_url(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidUrl("URL cannot be empty".into()));
    }
    let parsed =
        Url::parse(trimmed).map_err(|err| ClientError::InvalidUrl(format!("{trimmed}: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ClientError::InvalidUrl(format!(
            "unsupported scheme '{}' (expected http or https)",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ClientError::InvalidUrl("URL must include a host".into()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientError::InvalidUrl(
            "server URL must not contain embedded credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ClientError::InvalidUrl(
            "server URL must not contain query parameters or fragments".into(),
        ));
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

pub fn ws_url_for(normalized_base: &str) -> Result<String, ClientError> {
    let rest = if let Some(r) = normalized_base.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = normalized_base.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        return Err(ClientError::InvalidUrl(format!(
            "expected normalized http(s) URL, got '{normalized_base}'"
        )));
    };
    Ok(format!("{rest}/ws"))
}

/// Maximum HTTP response payload accepted by the CLI (8 MiB for JSON).
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct DownloadedAttachment {
    pub content_type: String,
    pub sha256: String,
    pub data: Vec<u8>,
}

/// Returns `true` when `normalized_url` uses unencrypted `http://` to a host
/// other than loopback (`localhost`, `127.0.0.1`, `::1`).
pub fn is_cleartext_non_loopback(normalized_url: &str) -> bool {
    let Ok(parsed) = Url::parse(normalized_url) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    true
}

#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
    ws_tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("base_url", &self.base_url)
            .field("custom_ca", &self.ws_tls_config.is_some())
            .finish()
    }
}

impl ApiClient {
    pub fn new(raw_base_url: &str) -> Result<Self, ClientError> {
        Self::with_ca_cert(raw_base_url, None)
    }

    pub fn with_ca_cert(raw_base_url: &str, ca_cert: Option<&Path>) -> Result<Self, ClientError> {
        ensure_rustls_provider();
        let base_url = normalize_server_url(raw_base_url)?;
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("messenger-cli/{}", env!("CARGO_PKG_VERSION")));

        let ws_tls_config = if let Some(ca_path) = ca_cert {
            let pem_bytes = std::fs::read(ca_path).map_err(|err| {
                ClientError::Network(format!("failed to read CA cert '{}': {err}", ca_path.display()))
            })?;
            let reqwest_certs = reqwest::Certificate::from_pem_bundle(&pem_bytes).map_err(|err| {
                ClientError::Network(format!(
                    "failed to parse CA cert '{}': {err}",
                    ca_path.display()
                ))
            })?;
            if reqwest_certs.is_empty() {
                return Err(ClientError::Network(format!(
                    "CA cert '{}' contains no PEM certificates",
                    ca_path.display()
                )));
            }
            // Pin HTTPS exclusively to the custom CA bundle (matching the WSS rustls trust store).
            builder = builder.tls_built_in_root_certs(false);
            for cert in reqwest_certs {
                builder = builder.add_root_certificate(cert);
            }

            let der_certs: Vec<rustls_pki_types::CertificateDer<'static>> =
                rustls_pki_types::pem::PemObject::pem_slice_iter(&pem_bytes)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        ClientError::Network(format!(
                            "failed to parse CA cert '{}': {err}",
                            ca_path.display()
                        ))
                    })?;
            let mut roots = rustls::RootCertStore::empty();
            let (added, _) = roots.add_parsable_certificates(der_certs);
            if added == 0 {
                return Err(ClientError::Network(format!(
                    "CA cert '{}' contains no valid X.509 certificates",
                    ca_path.display()
                )));
            }
            let tls_cfg =
                rustls::ClientConfig::builder_with_provider(crate::crypto::ring_crypto_provider())
                    .with_safe_default_protocol_versions()
                    .map_err(|err| ClientError::Network(format!("TLS protocol error: {err}")))?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            Some(Arc::new(tls_cfg))
        } else {
            None
        };

        let http = builder
            .build()
            .map_err(|err| ClientError::Network(err.to_string()))?;
        Ok(Self {
            base_url,
            http,
            ws_tls_config,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    pub async fn health(&self) -> Result<(StatusCode, HealthStatus), ClientError> {
        let resp = self
            .http
            .get(self.url("/health"))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let status = resp.status();
        let text = read_bounded_body(resp, MAX_RESPONSE_BYTES).await?;
        if (status.is_success() || status == StatusCode::SERVICE_UNAVAILABLE)
            && let Ok(parsed) = serde_json::from_str::<HealthStatus>(&text)
        {
            return Ok((status, parsed));
        }
        Err(parse_error_body(status, &text))
    }

    pub async fn register(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthResponse, ClientError> {
        self.register_with_invite_code(username, password, None)
            .await
    }

    pub async fn register_with_invite_code(
        &self,
        username: &str,
        password: &str,
        invite_code: Option<&str>,
    ) -> Result<AuthResponse, ClientError> {
        let mut payload = json!({ "username": username, "password": password });
        if let Some(code) = invite_code {
            payload["invite_code"] = json!(code);
        }
        let resp = self
            .http
            .post(self.url("/api/v1/users/register"))
            .json(&payload)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn logout(&self, token: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/logout"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = read_bounded_body(resp, MAX_RESPONSE_BYTES).await?;
        Err(parse_error_body(status, &text))
    }

    pub async fn logout_all(
        &self,
        token: &str,
        keep_current: bool,
    ) -> Result<LogoutAllResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/logout-all"))
            .bearer_auth(token)
            .json(&json!({ "keep_current": keep_current }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn change_password(
        &self,
        token: &str,
        current_password: &str,
        new_password: &str,
        keep_current_session: bool,
    ) -> Result<ChangePasswordResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/change-password"))
            .bearer_auth(token)
            .json(&json!({
                "current_password": current_password,
                "new_password": new_password,
                "keep_current_session": keep_current_session,
            }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn list_sessions(&self, token: &str) -> Result<Vec<SessionInfo>, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/sessions"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let list: SessionsListResponse = decode_json(resp).await?;
        Ok(list.sessions)
    }

    /// Revokes a single session owned by the caller.
    /// Returns `Ok(true)` if the server reports `revoked_current: true`
    /// (indicating the revoked session was the caller's active session).
    pub async fn revoke_session(&self, token: &str, session_id: Uuid) -> Result<bool, ClientError> {
        let resp = self
            .http
            .delete(self.url(&format!("/api/v1/sessions/{session_id}")))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let body: RevokeSessionResponse = decode_json(resp).await?;
        Ok(body.revoked_current)
    }

    pub async fn get_me(&self, token: &str) -> Result<User, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/users/me"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn list_users(&self, token: &str) -> Result<Vec<User>, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/users"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let list: UsersListResponse = decode_json(resp).await?;
        Ok(list.users)
    }

    pub async fn list_conversations(
        &self,
        token: &str,
    ) -> Result<Vec<ConversationSummary>, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/conversations"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let list: ConversationsListResponse = decode_json(resp).await?;
        Ok(list.conversations)
    }

    pub async fn mark_read(
        &self,
        token: &str,
        conversation_id: Uuid,
        seq: i64,
    ) -> Result<ReadCursor, ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/api/v1/conversations/{conversation_id}/read")))
            .bearer_auth(token)
            .json(&json!({ "seq": seq }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn create_direct_by_username(
        &self,
        token: &str,
        peer_username: &str,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/conversations/direct"))
            .bearer_auth(token)
            .json(&json!({ "peer_username": peer_username }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn create_direct_by_user_id(
        &self,
        token: &str,
        peer_user_id: Uuid,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/conversations/direct"))
            .bearer_auth(token)
            .json(&json!({ "peer_user_id": peer_user_id }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn create_group(
        &self,
        token: &str,
        name: &str,
        member_usernames: &[String],
        member_ids: &[Uuid],
        share_history_with_new_members: bool,
    ) -> Result<Conversation, ClientError> {
        let mut payload = json!({
            "name": name,
            "share_history_with_new_members": share_history_with_new_members,
        });
        if !member_usernames.is_empty() {
            payload["member_usernames"] = json!(member_usernames);
        }
        if !member_ids.is_empty() {
            payload["member_ids"] = json!(member_ids);
        }
        let resp = self
            .http
            .post(self.url("/api/v1/conversations/group"))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn rename_conversation(
        &self,
        token: &str,
        conversation_id: Uuid,
        name: &str,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .patch(self.url(&format!("/api/v1/conversations/{conversation_id}")))
            .bearer_auth(token)
            .json(&json!({ "name": name }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn set_group_history_visibility(
        &self,
        token: &str,
        conversation_id: Uuid,
        share_history_with_new_members: bool,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .patch(self.url(&format!("/api/v1/conversations/{conversation_id}")))
            .bearer_auth(token)
            .json(&json!({
                "share_history_with_new_members": share_history_with_new_members,
            }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn add_conversation_member_by_username(
        &self,
        token: &str,
        conversation_id: Uuid,
        username: &str,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/api/v1/conversations/{conversation_id}/members")))
            .bearer_auth(token)
            .json(&json!({ "username": username }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn add_conversation_member_by_id(
        &self,
        token: &str,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .post(self.url(&format!("/api/v1/conversations/{conversation_id}/members")))
            .bearer_auth(token)
            .json(&json!({ "user_id": user_id }))
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn remove_conversation_member(
        &self,
        token: &str,
        conversation_id: Uuid,
        user_id: Uuid,
    ) -> Result<Conversation, ClientError> {
        let resp = self
            .http
            .delete(self.url(&format!(
                "/api/v1/conversations/{conversation_id}/members/{user_id}"
            )))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn list_messages(
        &self,
        token: &str,
        conversation_id: Uuid,
        limit: Option<usize>,
        before_seq: Option<i64>,
        after_seq: Option<i64>,
    ) -> Result<MessagesListResponse, ClientError> {
        let mut req = self
            .http
            .get(self.url(&format!("/api/v1/conversations/{conversation_id}/messages")))
            .bearer_auth(token);

        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(lim) = limit {
            params.push(("limit", lim.to_string()));
        }
        if let Some(before) = before_seq {
            params.push(("before_seq", before.to_string()));
        }
        if let Some(after) = after_seq {
            params.push(("after_seq", after.to_string()));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn send_message(
        &self,
        token: &str,
        conversation_id: Uuid,
        body: &str,
        client_msg_id: Option<&str>,
    ) -> Result<Message, ClientError> {
        self.send_message_with_attachment(token, conversation_id, body, None, client_msg_id)
            .await
    }

    pub async fn send_message_with_attachment(
        &self,
        token: &str,
        conversation_id: Uuid,
        body: &str,
        attachment_id: Option<Uuid>,
        client_msg_id: Option<&str>,
    ) -> Result<Message, ClientError> {
        let mut payload = json!({
            "conversation_id": conversation_id,
            "body": body,
        });
        if let Some(cid) = client_msg_id {
            payload["client_msg_id"] = json!(cid);
        }
        if let Some(att_id) = attachment_id {
            payload["attachment_id"] = json!(att_id);
        }

        let resp = self
            .http
            .post(self.url("/api/v1/messages"))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn upload_image(
        &self,
        token: &str,
        conversation_id: Uuid,
        filename: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<crate::models::AttachmentMeta, ClientError> {
        let mut req = self
            .http
            .post(self.url(&format!("/api/v1/conversations/{conversation_id}/images")))
            .bearer_auth(token)
            .header("Content-Type", content_type)
            .body(bytes);
        if let Ok(val) = HeaderValue::from_str(filename) {
            req = req.header("X-Filename", val);
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn download_attachment(
        &self,
        token: &str,
        attachment_id: Uuid,
    ) -> Result<DownloadedAttachment, ClientError> {
        let resp = self
            .http
            .get(self.url(&format!("/api/v1/attachments/{attachment_id}")))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_bounded_body(resp, MAX_RESPONSE_BYTES).await?;
            return Err(parse_error_body(status, &text));
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let expected_sha256 = resp
            .headers()
            .get("x-content-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?
        {
            if bytes.len().saturating_add(chunk.len()) > crate::models::MAX_IMAGE_BYTES {
                return Err(ClientError::Network(format!(
                    "attachment download exceeded maximum size of {} bytes",
                    crate::models::MAX_IMAGE_BYTES
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        let actual_sha256 = crate::models::sha256_hex(&bytes);
        if let Some(ref expected) = expected_sha256
            && expected != &actual_sha256
        {
            return Err(ClientError::Network(format!(
                "attachment SHA-256 mismatch during download (expected {expected}, got {actual_sha256})"
            )));
        }
        Ok(DownloadedAttachment {
            content_type,
            sha256: actual_sha256,
            data: bytes,
        })
    }

    pub async fn storage_validation(
        &self,
        admin_token: &str,
    ) -> Result<ValidationStats, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/storage/validation"))
            .bearer_auth(admin_token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn storage_audit(&self, admin_token: &str) -> Result<AuditReport, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/storage/audit"))
            .bearer_auth(admin_token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    pub async fn admin_revoke_user_sessions(
        &self,
        admin_token: &str,
        target: &str,
    ) -> Result<AdminRevokeSessionsResponse, ClientError> {
        let safe_target = normalize_admin_user_target(target)?;
        let resp = self
            .http
            .post(self.url(&format!("/api/v1/admin/users/{safe_target}/revoke-sessions")))
            .bearer_auth(admin_token)
            .send()
            .await
            .map_err(|err| ClientError::Network(err.to_string()))?;
        decode_json(resp).await
    }

    /// Connects to `/ws` using `Authorization: Bearer <token>` (never puts the token in a query string).
    pub async fn connect_ws(&self, token: &str) -> Result<WsConnection, ClientError> {
        let ws_url = ws_url_for(&self.base_url)?;
        let mut request = ws_url
            .into_client_request()
            .map_err(|err| ClientError::WebSocket(err.to_string()))?;
        let mut auth_val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|err| ClientError::WebSocket(format!("invalid bearer token header: {err}")))?;
        auth_val.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, auth_val);

        let connect_fut = async {
            if let Some(ref tls_cfg) = self.ws_tls_config {
                connect_async_tls_with_config(
                    request,
                    None,
                    false,
                    Some(Connector::Rustls(Arc::clone(tls_cfg))),
                )
                .await
            } else {
                connect_async(request).await
            }
        };

        let (stream, _) = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_fut)
            .await
            .map_err(|_| {
                ClientError::WebSocket(format!(
                    "connection timed out after {}s",
                    WS_CONNECT_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|err| ClientError::WebSocket(err.to_string()))?;
        Ok(stream)
    }
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, ClientError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ClientError::Decode(format!(
            "server response exceeds maximum size of {max_bytes} bytes"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| ClientError::Network(err.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ClientError::Decode(format!(
                "server response exceeds maximum size of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|err| ClientError::Decode(format!("invalid UTF-8 response body: {err}")))
}

async fn decode_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ClientError> {
    let status = resp.status();
    let text = read_bounded_body(resp, MAX_RESPONSE_BYTES).await?;
    if status.is_success() {
        serde_json::from_str::<T>(&text).map_err(|err| ClientError::Decode(err.to_string()))
    } else {
        Err(parse_error_body(status, &text))
    }
}

fn parse_error_body(status: StatusCode, body: &str) -> ClientError {
    if let Ok(env) = serde_json::from_str::<ErrorEnvelope>(body) {
        return ClientError::Api {
            status: status.as_u16(),
            code: env.error.code,
            message: env.error.message,
        };
    }
    let snippet = body.trim();
    ClientError::Api {
        status: status.as_u16(),
        code: "http_error".into(),
        message: if snippet.is_empty() {
            status
                .canonical_reason()
                .unwrap_or("request failed")
                .to_string()
        } else {
            snippet.chars().take(200).collect()
        },
    }
}

pub(crate) fn normalize_admin_user_target(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidUrl("target user cannot be empty".into()));
    }
    if let Ok(user_id) = Uuid::parse_str(trimmed) {
        return Ok(user_id.to_string());
    }
    let candidate = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if matches!(candidate, "." | "..") {
        return Err(ClientError::InvalidUrl(
            "target user cannot be '.' or '..'".into(),
        ));
    }
    let normalized = normalize_username(candidate).map_err(ClientError::InvalidUrl)?;
    if matches!(normalized.as_str(), "." | "..")
        || normalized
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '%'))
    {
        return Err(ClientError::InvalidUrl(
            "target user contains disallowed path characters".into(),
        ));
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_validates_urls() {
        assert_eq!(
            normalize_server_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_server_url("  https://chat.example.com/// ").unwrap(),
            "https://chat.example.com"
        );
        assert!(normalize_server_url("ftp://example.com").is_err());
        assert!(normalize_server_url("http://user:pass@localhost:8080").is_err());
        assert!(normalize_server_url("http://localhost:8080?foo=bar").is_err());
    }

    #[test]
    fn derives_ws_urls() {
        assert_eq!(
            ws_url_for("http://127.0.0.1:8080").unwrap(),
            "ws://127.0.0.1:8080/ws"
        );
        assert_eq!(
            ws_url_for("https://chat.example.com").unwrap(),
            "wss://chat.example.com/ws"
        );
    }

    #[test]
    fn detects_cleartext_non_loopback_urls() {
        assert!(!is_cleartext_non_loopback("http://127.0.0.1:8080"));
        assert!(!is_cleartext_non_loopback("http://localhost:8080"));
        assert!(!is_cleartext_non_loopback("http://[::1]:8080"));
        assert!(!is_cleartext_non_loopback("https://chat.example.com"));
        assert!(is_cleartext_non_loopback("http://192.168.1.50:8080"));
        assert!(is_cleartext_non_loopback("http://chat.example.com"));
    }

    #[test]
    fn validates_admin_user_targets() {
        let uid = Uuid::new_v4();
        assert_eq!(
            normalize_admin_user_target(&uid.to_string()).unwrap(),
            uid.to_string()
        );
        assert_eq!(normalize_admin_user_target("@Alice").unwrap(), "alice");
        assert_eq!(normalize_admin_user_target("@username").unwrap(), "username");
        assert_eq!(normalize_admin_user_target("username").unwrap(), "username");
        assert_eq!(
            normalize_admin_user_target("bob_1.2-3").unwrap(),
            "bob_1.2-3"
        );

        for bad in [
            "",
            ".",
            "..",
            "@.",
            "@..",
            "@ ..",
            "../foo",
            "../other",
            "user/extra",
            "user\\extra",
            "alice/revoke",
            "user?x=1",
            "alice?foo=bar",
            "user#frag",
            "user%2fbar",
        ] {
            assert!(
                normalize_admin_user_target(bad).is_err(),
                "expected target {bad:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn revoke_session_reads_revoked_current_from_json_without_set_cookie() {
        use axum::Json;
        use axum::extract::Path as AxumPath;
        use axum::http::header::SET_COOKIE;
        use axum::response::IntoResponse;
        use axum::routing::delete;
        use tokio::net::TcpListener;

        let self_id = Uuid::new_v4();
        let other_id = Uuid::new_v4();

        let app = axum::Router::new().route(
            "/api/v1/sessions/{id}",
            delete(move |AxumPath(id): AxumPath<Uuid>| async move {
                if id == self_id {
                    // Return 200 OK JSON with NO Set-Cookie header.
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({ "revoked_current": true })),
                    )
                        .into_response()
                } else {
                    // Return revoked_current: false even when a Set-Cookie clear header is present
                    // to confirm the client relies solely on the JSON response body.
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
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api = ApiClient::new(&format!("http://{addr}")).unwrap();
        assert!(api.revoke_session("tok", self_id).await.unwrap());
        assert!(!api.revoke_session("tok", other_id).await.unwrap());

        task.abort();
    }

    #[tokio::test]
    async fn change_password_surfaces_403_invalid_current_password() {
        use axum::Json;
        use axum::routing::post;
        use tokio::net::TcpListener;

        let app = axum::Router::new().route(
            "/api/v1/auth/change-password",
            post(|| async {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": {
                            "code": "invalid_current_password",
                            "message": "current password is incorrect"
                        }
                    })),
                )
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api = ApiClient::new(&format!("http://{addr}")).unwrap();
        let err = api
            .change_password("tok", "wrong-pass", "new-strong-password-123", true)
            .await
            .unwrap_err();
        match err {
            ClientError::Api {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 403);
                assert_eq!(code, "invalid_current_password");
                assert_eq!(message, "current password is incorrect");
            }
            other => panic!("expected ClientError::Api, got {other:?}"),
        }

        task.abort();
    }
}
