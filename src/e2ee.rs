use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    MAX_GROUP_MEMBERS, MAX_IMAGE_BYTES, has_visible_message_content, is_disallowed_label_char,
    sha256_hex,
};

/// Message `content_type` identifying client-side AES-256-GCM E2EE payloads.
pub const E2EE_MESSAGE_CONTENT_TYPE: &str = "application/x-e2ee-v1";

/// Maximum body size (32 KiB) for `application/x-e2ee-v1` messages, leaving room
/// for base64 + JSON envelope overhead on top of a 16 KiB plaintext message.
pub const MAX_E2EE_MESSAGE_BYTES: usize = 32 * 1024;

/// Minimum opaque encrypted blob size (at least a 16-byte AES-GCM authentication tag).
pub const MIN_ENCRYPTED_BLOB_BYTES: usize = 16;

/// Maximum opaque encrypted blob size (`MAX_IMAGE_BYTES + 16` for AES-GCM tag).
pub const MAX_ENCRYPTED_BLOB_BYTES: usize = MAX_IMAGE_BYTES + 16;

/// Minimum encrypted Recovery Key backup payload size (16-byte GCM tag).
pub const MIN_E2EE_BACKUP_BYTES: usize = 16;

/// Maximum encrypted Recovery Key backup payload size (2 MiB).
pub const MAX_E2EE_BACKUP_BYTES: usize = 2 * 1024 * 1024;

/// Maximum Unicode scalar values allowed in a device label.
pub const MAX_DEVICE_LABEL_CHARS: usize = 64;

/// Maximum UTF-8 bytes allowed in a device label.
pub const MAX_DEVICE_LABEL_BYTES: usize = 128;

/// Maximum non-revoked E2EE devices a single user may hold simultaneously.
pub const MAX_ACTIVE_DEVICES_PER_USER: usize = 32;

/// Maximum total (active + revoked) E2EE device rows retained per user.
pub const MAX_TOTAL_DEVICES_PER_USER: usize = 128;

/// Maximum key envelopes accepted in a single epoch rotation or backfill request.
pub const MAX_ENVELOPES_PER_REQUEST: usize = MAX_GROUP_MEMBERS * MAX_ACTIVE_DEVICES_PER_USER;

/// Maximum distinct user IDs accepted in a single `POST /api/v1/e2ee/bundles` batch query.
pub const MAX_E2EE_BUNDLE_BATCH_USERS: usize = 128;

/// Expected decoded byte length of an uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
const P256_UNCOMPRESSED_PUBKEY_BYTES: usize = 65;

/// Expected decoded byte length of an IEEE P1363 ECDSA P-256 signature (`r || s`).
const P256_P1363_SIGNATURE_BYTES: usize = 64;

/// Allowed decoded byte range for a wrapped conversation epoch key
/// (typically 12B nonce + 32B key + 16B GCM tag = 60B, or 48B deterministic nonce).
const MIN_WRAPPED_KEY_BYTES: usize = 48;
const MAX_WRAPPED_KEY_BYTES: usize = 128;

/// Expected decoded byte length of an AES-256-GCM 96-bit nonce.
const AES_GCM_NONCE_BYTES: usize = 12;

fn decode_canonical_b64(raw: &str, max_decoded: usize, field: &str) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    let max_b64_len = max_decoded.div_ceil(3).saturating_mul(4);
    if raw.len() > max_b64_len {
        return Err(format!("{field} exceeds maximum allowed length"));
    }
    let decoded = BASE64_STD
        .decode(raw)
        .map_err(|_| format!("{field} must be valid standard base64"))?;
    if BASE64_STD.encode(&decoded) != raw {
        return Err(format!("{field} must use canonical standard base64 encoding"));
    }
    Ok(decoded)
}

/// Validates a canonical standard-base64 uncompressed SEC1 P-256 public key
/// (exact 65 bytes starting with `0x04`, non-zero coordinates).
pub fn validate_p256_public_key_b64(raw: &str, field: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, P256_UNCOMPRESSED_PUBKEY_BYTES, field)?;
    if bytes.len() != P256_UNCOMPRESSED_PUBKEY_BYTES || bytes[0] != 0x04 {
        return Err(format!(
            "{field} must be a 65-byte uncompressed SEC1 P-256 public key (0x04 prefix)"
        ));
    }
    if bytes[1..33].iter().all(|&b| b == 0) || bytes[33..65].iter().all(|&b| b == 0) {
        return Err(format!("{field} contains an invalid all-zero coordinate"));
    }
    Ok(raw.to_string())
}

/// Validates a canonical standard-base64 IEEE P1363 ECDSA P-256 signature
/// (exact 64 bytes `r || s`, both non-zero).
pub fn validate_p256_signature_b64(raw: &str, field: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, P256_P1363_SIGNATURE_BYTES, field)?;
    if bytes.len() != P256_P1363_SIGNATURE_BYTES {
        return Err(format!(
            "{field} must be a 64-byte IEEE P1363 ECDSA P-256 signature"
        ));
    }
    if bytes[0..32].iter().all(|&b| b == 0) || bytes[32..64].iter().all(|&b| b == 0) {
        return Err(format!("{field} contains an invalid all-zero signature half"));
    }
    Ok(raw.to_string())
}

/// Validates a canonical standard-base64 wrapped epoch key (`48..=128` decoded bytes).
pub fn validate_wrapped_key_b64(raw: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, MAX_WRAPPED_KEY_BYTES, "wrapped_key")?;
    if bytes.len() < MIN_WRAPPED_KEY_BYTES || bytes.len() > MAX_WRAPPED_KEY_BYTES {
        return Err(format!(
            "wrapped_key must decode to between {MIN_WRAPPED_KEY_BYTES} and {MAX_WRAPPED_KEY_BYTES} bytes"
        ));
    }
    Ok(raw.to_string())
}

/// Validates a canonical standard-base64 12-byte AES-256-GCM nonce.
pub fn validate_gcm_nonce_b64(raw: &str, field: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, AES_GCM_NONCE_BYTES, field)?;
    if bytes.len() != AES_GCM_NONCE_BYTES {
        return Err(format!("{field} must decode to exactly {AES_GCM_NONCE_BYTES} bytes"));
    }
    Ok(raw.to_string())
}

/// Validates and decodes a canonical standard-base64 Recovery Key backup ciphertext
/// (`16..=MAX_E2EE_BACKUP_BYTES` decoded bytes).
pub fn validate_backup_ciphertext_b64(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = decode_canonical_b64(raw, MAX_E2EE_BACKUP_BYTES, "ciphertext")?;
    if bytes.len() < MIN_E2EE_BACKUP_BYTES {
        return Err(format!(
            "ciphertext must be at least {MIN_E2EE_BACKUP_BYTES} bytes"
        ));
    }
    if bytes.len() > MAX_E2EE_BACKUP_BYTES {
        return Err(format!(
            "ciphertext exceeds maximum size of {MAX_E2EE_BACKUP_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

/// Validates and normalizes an E2EE device label (e.g. `"Safari on iOS"` or `"messenger-cli"`).
pub fn sanitize_device_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !has_visible_message_content(trimmed) {
        return Err("device label cannot be empty".into());
    }
    if trimmed.chars().any(is_disallowed_label_char) {
        return Err(
            "device label contains disallowed control, BiDi, or invisible formatting characters"
                .into(),
        );
    }
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > MAX_DEVICE_LABEL_CHARS {
        return Err(format!(
            "device label must be between 1 and {MAX_DEVICE_LABEL_CHARS} characters"
        ));
    }
    if trimmed.len() > MAX_DEVICE_LABEL_BYTES {
        return Err(format!(
            "device label must be at most {MAX_DEVICE_LABEL_BYTES} UTF-8 bytes"
        ));
    }
    Ok(trimmed.to_string())
}

/// Per-user Root Identity public key (`ECDSA P-256`) published for cross-signing devices
/// and out-of-band Safety Number / QR verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentity {
    pub user_id: Uuid,
    pub identity_pub: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A cross-signed user device keypair registered under a user's Root Identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDevice {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub label: String,
    pub sign_pub: String,
    pub dh_pub: String,
    pub root_signature: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Public E2EE key bundle for a single user (root identity + active cross-signed devices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserE2eeBundle {
    pub user_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<UserIdentity>,
    pub devices: Vec<UserDevice>,
}

/// A per-device wrapped conversation epoch key envelope (`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationKeyEnvelope {
    pub conversation_id: Uuid,
    pub epoch: i32,
    pub target_device_id: Uuid,
    pub sender_device_id: Uuid,
    pub ephemeral_pub: String,
    pub wrapped_key: String,
    pub signature: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for ConversationKeyEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationKeyEnvelope")
            .field("conversation_id", &self.conversation_id)
            .field("epoch", &self.epoch)
            .field("target_device_id", &self.target_device_id)
            .field("sender_device_id", &self.sender_device_id)
            .field("ephemeral_pub", &self.ephemeral_pub)
            .field(
                "wrapped_key",
                &format!("<redacted:{} bytes>", self.wrapped_key.len()),
            )
            .field("signature", &self.signature)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Metadata summary of a user's encrypted Recovery Key backup (never carries raw ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyBackupMeta {
    pub user_id: Uuid,
    pub version: i64,
    pub nonce: String,
    pub byte_size: i64,
    pub sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Complete opaque encrypted Recovery Key backup stored for multi-device history sync.
#[derive(Clone, PartialEq, Eq)]
pub struct UserKeyBackup {
    pub user_id: Uuid,
    pub version: i64,
    pub nonce: String,
    pub ciphertext: Vec<u8>,
    pub updated_at: OffsetDateTime,
}

impl UserKeyBackup {
    pub fn meta(&self) -> UserKeyBackupMeta {
        UserKeyBackupMeta {
            user_id: self.user_id,
            version: self.version,
            nonce: self.nonce.clone(),
            byte_size: self.ciphertext.len() as i64,
            sha256: sha256_hex(&self.ciphertext),
            updated_at: self.updated_at,
        }
    }
}

impl std::fmt::Debug for UserKeyBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKeyBackup")
            .field("user_id", &self.user_id)
            .field("version", &self.version)
            .field("nonce", &self.nonce)
            .field(
                "ciphertext",
                &format!("<redacted:{} bytes>", self.ciphertext.len()),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Input payload for creating a single conversation key envelope inside a storage transaction.
#[derive(Clone)]
pub struct NewKeyEnvelope {
    pub epoch: i32,
    pub target_device_id: Uuid,
    pub ephemeral_pub: String,
    pub wrapped_key: String,
    pub signature: String,
}

impl std::fmt::Debug for NewKeyEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKeyEnvelope")
            .field("epoch", &self.epoch)
            .field("target_device_id", &self.target_device_id)
            .field("ephemeral_pub", &self.ephemeral_pub)
            .field(
                "wrapped_key",
                &format!("<redacted:{} bytes>", self.wrapped_key.len()),
            )
            .field("signature", &self.signature)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::utc_now_micros;

    fn sample_pubkey_b64(seed: u8) -> String {
        let mut bytes = [seed; 65];
        bytes[0] = 0x04;
        BASE64_STD.encode(bytes)
    }

    fn sample_sig_b64(seed: u8) -> String {
        BASE64_STD.encode([seed; 64])
    }

    #[test]
    fn validates_canonical_p256_public_keys() {
        let valid = sample_pubkey_b64(0x11);
        assert_eq!(
            validate_p256_public_key_b64(&valid, "identity_pub").unwrap(),
            valid
        );

        // Wrong prefix (compressed 0x02 instead of uncompressed 0x04)
        let mut compressed = [0x11u8; 65];
        compressed[0] = 0x02;
        assert!(validate_p256_public_key_b64(&BASE64_STD.encode(compressed), "identity_pub").is_err());

        // Wrong length (64 bytes)
        let mut short = [0x11u8; 64];
        short[0] = 0x04;
        assert!(validate_p256_public_key_b64(&BASE64_STD.encode(short), "identity_pub").is_err());

        // All-zero X coordinate
        let mut zero_x = [0x11u8; 65];
        zero_x[0] = 0x04;
        zero_x[1..33].fill(0);
        assert!(validate_p256_public_key_b64(&BASE64_STD.encode(zero_x), "identity_pub").is_err());

        // Non-canonical whitespace
        assert!(validate_p256_public_key_b64(&format!(" {valid}"), "identity_pub").is_err());
    }

    #[test]
    fn validates_canonical_p256_signatures() {
        let valid = sample_sig_b64(0x22);
        assert_eq!(
            validate_p256_signature_b64(&valid, "signature").unwrap(),
            valid
        );

        // Wrong length (63 bytes)
        assert!(validate_p256_signature_b64(&BASE64_STD.encode([0x22u8; 63]), "signature").is_err());

        // All-zero r half
        let mut zero_r = [0x22u8; 64];
        zero_r[0..32].fill(0);
        assert!(validate_p256_signature_b64(&BASE64_STD.encode(zero_r), "signature").is_err());
    }

    #[test]
    fn validates_wrapped_key_nonce_and_backup_ciphertext() {
        let wrapped = BASE64_STD.encode([0xAAu8; 60]);
        assert_eq!(validate_wrapped_key_b64(&wrapped).unwrap(), wrapped);
        assert!(validate_wrapped_key_b64(&BASE64_STD.encode([0xAAu8; 47])).is_err());
        assert!(validate_wrapped_key_b64(&BASE64_STD.encode([0xAAu8; 129])).is_err());

        let nonce = BASE64_STD.encode([0xBBu8; 12]);
        assert_eq!(validate_gcm_nonce_b64(&nonce, "nonce").unwrap(), nonce);
        assert!(validate_gcm_nonce_b64(&BASE64_STD.encode([0xBBu8; 11]), "nonce").is_err());
        assert!(validate_gcm_nonce_b64(&BASE64_STD.encode([0xBBu8; 13]), "nonce").is_err());

        let ct_b64 = BASE64_STD.encode([0xCCu8; 32]);
        assert_eq!(validate_backup_ciphertext_b64(&ct_b64).unwrap(), vec![0xCCu8; 32]);
        assert!(validate_backup_ciphertext_b64(&BASE64_STD.encode([0xCCu8; 15])).is_err());
    }

    #[test]
    fn sanitizes_device_labels_strictly() {
        assert_eq!(sanitize_device_label("  Safari on iOS  ").unwrap(), "Safari on iOS");
        assert!(sanitize_device_label("   ").is_err());
        assert!(sanitize_device_label("foo\nbar").is_err());
        assert!(sanitize_device_label("foo\u{202E}bar").is_err());
        assert!(sanitize_device_label(&"a".repeat(65)).is_err());
    }

    #[test]
    fn debug_redacts_wrapped_key_and_backup_ciphertext() {
        let env = ConversationKeyEnvelope {
            conversation_id: Uuid::new_v4(),
            epoch: 1,
            target_device_id: Uuid::new_v4(),
            sender_device_id: Uuid::new_v4(),
            ephemeral_pub: sample_pubkey_b64(0x01),
            wrapped_key: "SUPER_SECRET_WRAPPED_KEY_MATERIAL_SHOULD_NOT_APPEAR".into(),
            signature: sample_sig_b64(0x02),
            created_at: utc_now_micros(),
        };
        let env_dbg = format!("{env:?}");
        assert!(!env_dbg.contains("SUPER_SECRET_WRAPPED_KEY_MATERIAL"));
        assert!(env_dbg.contains("<redacted:"));

        let backup = UserKeyBackup {
            user_id: Uuid::new_v4(),
            version: 1,
            nonce: BASE64_STD.encode([0x42u8; 12]),
            ciphertext: b"SUPER_SECRET_BACKUP_CIPHERTEXT".to_vec(),
            updated_at: utc_now_micros(),
        };
        let bak_dbg = format!("{backup:?}");
        assert!(!bak_dbg.contains("SUPER_SECRET_BACKUP_CIPHERTEXT"));
        assert!(bak_dbg.contains("<redacted:30 bytes>"));
    }
}
