use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Returns the current UTC timestamp truncated to microsecond precision.
///
/// PostgreSQL `TIMESTAMPTZ` stores microsecond precision, so truncating here ensures
/// exact 1-to-1 equality between PostgreSQL and `db-engine` records.
pub fn utc_now_micros() -> DateTime<Utc> {
    let micros = Utc::now().timestamp_micros();
    DateTime::from_timestamp_micros(micros).expect("valid UTC timestamp")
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
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub user_id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    Direct,
    /// Reserved for future group chat support.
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

impl TryFrom<&str> for ConversationKind {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "direct" => Ok(ConversationKind::Direct),
            "group" => Ok(ConversationKind::Group),
            other => Err(format!("unknown conversation kind '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversation {
    pub id: Uuid,
    pub kind: ConversationKind,
    pub direct_key: Option<String>,
    /// Always kept sorted ascending so comparisons across storage engines are deterministic.
    pub members: Vec<Uuid>,
    pub last_seq: i64,
    pub created_at: DateTime<Utc>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub seq: i64,
    pub sender_id: Uuid,
    /// Populated for 1-1 direct messages; `None` for future group chats.
    pub recipient_id: Option<Uuid>,
    /// Defaults to `"text/plain"`; allows future E2EE ciphertext envelopes without schema breaks.
    pub content_type: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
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
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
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
        delivered_at: DateTime<Utc>,
    },
    ReadUpdated {
        conversation_id: Uuid,
        user_id: Uuid,
        last_read_seq: i64,
    },
    Pong,
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_msg_id: Option<String>,
        code: String,
        message: String,
    },
}
