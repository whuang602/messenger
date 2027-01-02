use ring::digest::{SHA256, digest as ring_digest};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

pub use crate::e2ee::*;

/// Maximum accepted raw image upload size (10 MiB).
pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum number of members allowed in a group conversation.
pub const MAX_GROUP_MEMBERS: usize = 64;
/// Maximum number of Unicode scalar values allowed in a group conversation name.
pub const MAX_GROUP_NAME_CHARS: usize = 64;

/// Computes the raw 32-byte SHA-256 digest of `bytes` using hardware-accelerated `ring`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = ring_digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(bytes);
    let mut buf = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        buf[i * 2] = HEX[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    // SAFETY: `buf` contains exclusively ASCII hex digits from `HEX`.
    String::from_utf8(buf.to_vec()).expect("valid ASCII hex")
}

/// Detects a supported raster image format strictly from magic bytes (never
/// trusting untrusted `Content-Type` headers, and intentionally excluding SVG
/// to prevent stored XSS).
pub fn detect_image_content_type(bytes: &[u8]) -> Option<&'static str> {
    // PNG: 8-byte signature \x89PNG\r\n\x1a\n
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    // JPEG: SOI marker \xFF\xD8\xFF
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("image/jpeg");
    }
    // GIF: GIF87a or GIF89a
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("image/gif");
    }
    // WebP: RIFF <4-byte size> WEBP
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Default file extension for a detected image MIME type.
pub fn default_extension_for_image(content_type: &str) -> &'static str {
    match content_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => "bin",
    }
}

/// Sanitizes an optional client-supplied filename into a safe, single-segment
/// display filename with no path traversal, quotes, or control characters.
pub fn sanitize_attachment_filename(raw: Option<&str>, content_type: &str) -> String {
    let fallback = format!("image.{}", default_extension_for_image(content_type));
    let Some(raw) = raw else {
        return fallback;
    };
    // Strip any directory prefix on either Unix or Windows paths.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '"' | '\'' | ';' | '\0' | '/' | '\\')
                && !is_invisible_or_blank_char(c)
                || c == ' '
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return fallback;
    }
    // Cap length at 180 chars on a valid UTF-8 boundary.
    let truncated: String = trimmed.chars().take(180).collect();
    if truncated.is_empty() {
        fallback
    } else {
        truncated
    }
}

/// Converts `dt` to UTC and truncates sub-microsecond nanoseconds so timestamps
/// match PostgreSQL `TIMESTAMPTZ` microsecond precision identically in both stores.
pub fn truncate_to_utc_micros(dt: OffsetDateTime) -> OffsetDateTime {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let nanos = (utc.nanosecond() / 1_000) * 1_000;
    utc.replace_nanosecond(nanos)
        .expect("valid microsecond UTC timestamp")
}

/// Returns the current UTC timestamp truncated to microsecond precision.
///
/// PostgreSQL `TIMESTAMPTZ` stores microsecond precision, so truncating here ensures
/// exact 1-to-1 equality between PostgreSQL and `db-engine` records.
pub fn utc_now_micros() -> OffsetDateTime {
    truncate_to_utc_micros(OffsetDateTime::now_utc())
}

/// Validates and normalizes a username.
///
/// Rejects leading/trailing whitespace, non-ASCII characters, and disallowed
/// punctuation rather than silently trimming whitespace. Uppercase ASCII
/// letters are normalized to lowercase.
pub fn normalize_username(raw: &str) -> Result<String, String> {
    if !raw.is_ascii() {
        return Err(
            "username may only contain ASCII letters, digits, '_', '-', and '.'".into(),
        );
    }
    let normalized = raw.to_ascii_lowercase();
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "username may only contain ASCII letters, digits, '_', '-', and '.'".into(),
        );
    }
    if normalized.len() < 2 || normalized.len() > 32 {
        return Err("username must be between 2 and 32 characters".into());
    }
    Ok(normalized)
}

/// Returns `true` if `c` is whitespace, a control character, or an invisible/blank
/// Unicode format character that carries no visible glyph on its own.
pub fn is_invisible_or_blank_char(c: char) -> bool {
    if c.is_whitespace() || c.is_control() {
        return true;
    }
    matches!(
        c,
        // Soft hyphen, Combining Grapheme Joiner, Arabic Letter Mark
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            // Hangul Choseong/Jungseong Fillers
            | '\u{115F}'..='\u{1160}'
            // Khmer Vowel Inherent Aq / Aa
            | '\u{17B4}'..='\u{17B5}'
            // Mongolian Vowel Separator
            | '\u{180E}'
            // Zero-width space/joiners, LRM/RLM
            | '\u{200B}'..='\u{200F}'
            // BiDi embeddings/overrides/pop
            | '\u{202A}'..='\u{202E}'
            // Word joiner, invisible math operators, BiDi isolates, deprecated format chars
            | '\u{2060}'..='\u{206F}'
            // Braille Pattern Blank (renders visually empty)
            | '\u{2800}'
            // Hangul Filler & Halfwidth Hangul Filler
            | '\u{3164}'
            | '\u{FFA0}'
            // Variation selectors (non-rendering on their own)
            | '\u{FE00}'..='\u{FE0F}'
            // BOM / Zero-Width No-Break Space
            | '\u{FEFF}'
            // Unicode Tags & Variation Selectors Supplement
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Returns `true` if `body` contains at least one visible (non-blank, non-invisible) character.
pub fn has_visible_message_content(body: &str) -> bool {
    body.chars().any(|c| !is_invisible_or_blank_char(c))
}

/// Validates and normalizes a group conversation name.
///
/// Trims leading/trailing whitespace, rejects empty or invisible-only names,
/// rejects NUL, C0/C1 control characters, DEL, Unicode line/paragraph separators
/// (`U+2028`/`U+2029`), BiDi override/isolate controls, and zero-width/invisible
/// spoofing characters (while allowing emoji ZWJ `U+200D` and VS16 `U+FE0F` inside
/// visible names), and enforces 1..=64 Unicode scalar values and at most 128 UTF-8 bytes.
pub fn normalize_group_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !has_visible_message_content(trimmed) {
        return Err("group name cannot be empty".into());
    }
    if trimmed.chars().any(is_disallowed_label_char) {
        return Err(
            "group name contains disallowed control, BiDi, or invisible formatting characters"
                .into(),
        );
    }
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > MAX_GROUP_NAME_CHARS {
        return Err(format!(
            "group name must be between 1 and {MAX_GROUP_NAME_CHARS} characters"
        ));
    }
    if trimmed.len() > 128 {
        return Err("group name must be at most 128 UTF-8 bytes".into());
    }
    Ok(trimmed.to_string())
}

pub(crate) fn is_disallowed_label_char(c: char) -> bool {
    c == '\0'
        || c.is_control()
        || matches!(
            c,
            // Soft hyphen, Combining Grapheme Joiner, Arabic Letter Mark
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                // Hangul Fillers, Khmer Vowel Inherent, Mongolian Vowel Separator
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                // Zero-width space/non-joiner and LRM/RLM (intentionally allow U+200D ZWJ for emoji)
                | '\u{200B}'
                | '\u{200C}'
                | '\u{200E}'
                | '\u{200F}'
                // Unicode Line / Paragraph Separators (single-line breaks)
                | '\u{2028}'
                | '\u{2029}'
                // BiDi embeddings / overrides / pop
                | '\u{202A}'..='\u{202E}'
                // Word joiner, invisible math operators, BiDi isolates, deprecated format chars
                | '\u{2060}'..='\u{206F}'
                // Visually blank filler characters
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FFA0}'
                // BOM / Zero-Width No-Break Space
                | '\u{FEFF}'
                // Unicode Tags and Variation Selectors Supplement (invisible spoofing chars)
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

/// Deterministic canonical key for a 1-1 conversation between two distinct users.
pub fn direct_conversation_key(a: Uuid, b: Uuid) -> String {
    if a <= b {
        format!("{a}:{b}")
    } else {
        format!("{b}:{a}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Internal storage representation pairing a public [`User`] with its optional Argon2id
/// `password_hash`. Never serialized directly to public API responses.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserCredentials {
    #[serde(flatten)]
    pub user: User,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
}

impl std::fmt::Debug for UserCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredentials")
            .field("user", &self.user)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Maximum UTF-8 byte length stored for a sanitized session `user_agent` label.
pub const MAX_USER_AGENT_BYTES: usize = 256;

fn is_disallowed_user_agent_char(c: char) -> bool {
    c.is_control()
        || is_disallowed_label_char(c)
        || matches!(
            c,
            '\u{200D}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E01EF}'
        )
}

/// Sanitizes an optional client `User-Agent` (or client label) into a safe,
/// single-line UTF-8 string with control and invisible/BiDi characters stripped
/// and length capped at [`MAX_USER_AGENT_BYTES`].
pub fn sanitize_user_agent(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let mut cleaned = String::new();
    let mut last_was_space = false;

    for ch in raw.chars() {
        let mapped = if ch == '\t' || ch == '\r' || ch == '\n' {
            ' '
        } else if is_disallowed_user_agent_char(ch) {
            continue;
        } else {
            ch
        };

        if mapped.is_whitespace() {
            if cleaned.is_empty() || last_was_space {
                continue;
            }
            if cleaned.len() + 1 > MAX_USER_AGENT_BYTES {
                break;
            }
            cleaned.push(' ');
            last_was_space = true;
        } else {
            let ch_len = mapped.len_utf8();
            if cleaned.len() + ch_len > MAX_USER_AGENT_BYTES {
                break;
            }
            cleaned.push(mapped);
            last_was_space = false;
        }
    }

    let trimmed = cleaned.trim_end();
    if trimmed.is_empty() || !has_visible_message_content(trimmed) {
        None
    } else if trimmed.len() == cleaned.len() {
        Some(cleaned)
    } else {
        Some(trimmed.to_string())
    }
}

fn default_session_id() -> Uuid {
    Uuid::new_v4()
}

fn default_last_seen_at() -> OffsetDateTime {
    utc_now_micros()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    #[serde(default = "default_session_id")]
    pub id: Uuid,
    pub token: String,
    pub user_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(
        default = "default_last_seen_at",
        with = "time::serde::rfc3339"
    )]
    pub last_seen_at: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("user_agent", &self.user_agent)
            .field("created_at", &self.created_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Public session metadata returned by `GET /api/v1/sessions`.
///
/// Intentionally omits both raw session tokens and SHA-256 token hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    pub is_current: bool,
}

impl Session {
    pub fn to_info(&self, current_token_hash: &str) -> SessionInfo {
        SessionInfo {
            id: self.id,
            user_agent: self.user_agent.clone(),
            created_at: self.created_at,
            last_seen_at: self.last_seen_at,
            expires_at: self.expires_at,
            is_current: self.token == current_token_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    Direct,
    /// Multi-member group chat.
    Group,
}

impl ConversationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConversationKind::Direct => "direct",
            ConversationKind::Group => "group",
        }
    }
}

impl std::str::FromStr for ConversationKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "direct" => Ok(ConversationKind::Direct),
            "group" => Ok(ConversationKind::Group),
            other => Err(format!("unknown conversation kind '{other}'")),
        }
    }
}

impl TryFrom<&str> for ConversationKind {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversation {
    pub id: Uuid,
    pub kind: ConversationKind,
    pub direct_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_id: Option<Uuid>,
    #[serde(default)]
    pub share_history_with_new_members: bool,
    #[serde(default)]
    pub current_e2ee_epoch: i32,
    /// Always kept sorted ascending so comparisons across storage engines are deterministic.
    pub members: Vec<Uuid>,
    pub last_seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Conversation {
    pub fn other_direct_member(&self, user_id: Uuid) -> Option<Uuid> {
        if self.kind != ConversationKind::Direct {
            return None;
        }
        self.members.iter().copied().find(|&id| id != user_id)
    }

    pub fn has_member(&self, user_id: Uuid) -> bool {
        self.members.contains(&user_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadCursor {
    pub conversation_id: Uuid,
    pub user_id: Uuid,
    pub last_read_seq: i64,
}

fn default_min_e2ee_epoch() -> i32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberVisibility {
    pub conversation_id: Uuid,
    pub user_id: Uuid,
    pub visible_from_seq: i64,
    #[serde(default = "default_min_e2ee_epoch")]
    pub min_e2ee_epoch: i32,
}

/// API projection of a [`Conversation`] enriched with caller-specific read state
/// and the latest message preview for unified multi-surface conversation lists.
///
/// Flattens `conversation` so existing JSON consumers reading top-level `id`,
/// `members`, `last_seq`, and `created_at` remain 100% compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSummary {
    #[serde(flatten)]
    pub conversation: Conversation,
    #[serde(default)]
    pub last_read_seq: i64,
    #[serde(default)]
    pub unread_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
}

impl std::ops::Deref for ConversationSummary {
    type Target = Conversation;

    fn deref(&self) -> &Self::Target {
        &self.conversation
    }
}

/// Metadata describing a lossless binary image attachment stored in PostgreSQL
/// and mirrored 1-for-1 into `db-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub uploader_id: Uuid,
    pub content_type: String,
    pub filename: String,
    pub byte_size: i64,
    pub sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Complete image attachment including raw lossless bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub meta: AttachmentMeta,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub seq: i64,
    pub sender_id: Uuid,
    /// Populated for 1-1 direct messages; `None` for group chats.
    pub recipient_id: Option<Uuid>,
    /// Defaults to `"text/plain"` (or attachment MIME type); allows future E2EE ciphertext envelopes without schema breaks.
    pub content_type: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<AttachmentMeta>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub delivered_at: Option<OffsetDateTime>,
}

/// Frames sent from a client over the WebSocket connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientWsMessage {
    SendMessage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<Uuid>,
        #[serde(default)]
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<Uuid>,
    },
    MarkRead {
        conversation_id: Uuid,
        seq: i64,
    },
    Ping,
}

/// Frames pushed from the server to a client over the WebSocket connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerWsMessage {
    Connected {
        user: User,
    },
    MessageAck {
        #[serde(skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
        message: Message,
    },
    Message {
        message: Message,
    },
    Delivered {
        message_id: Uuid,
        conversation_id: Uuid,
        #[serde(with = "time::serde::rfc3339")]
        delivered_at: OffsetDateTime,
    },
    ReadUpdated {
        conversation_id: Uuid,
        user_id: Uuid,
        last_read_seq: i64,
    },
    ConversationUpdated {
        conversation: Conversation,
    },
    ConversationRemoved {
        conversation_id: Uuid,
    },
    EpochRotated {
        conversation_id: Uuid,
        epoch: i32,
        sender_device_id: Uuid,
    },
    E2eeIdentityChanged {
        user_id: Uuid,
        identity_pub: String,
    },
    E2eeDeviceChanged {
        user_id: Uuid,
        device_id: Uuid,
        action: String,
    },
    Pong,
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
        code: String,
        message: String,
    },
}
