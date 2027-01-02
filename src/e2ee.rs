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

/// Returns `true` when `raw` matches [`E2EE_MESSAGE_CONTENT_TYPE`] ignoring surrounding
/// whitespace and ASCII case.
pub fn is_e2ee_message_content_type(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case(E2EE_MESSAGE_CONTENT_TYPE)
}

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

/// Soft threshold at which unreferenced revoked device rows are lazily pruned during
/// registration to keep per-user device tables compact.
pub const LAZY_EVICT_REVOKED_DEVICES_THRESHOLD: usize = 128;

/// Hard ceiling on total (active + historical revoked) E2EE device rows retained per user.
/// Sized well above `LAZY_EVICT_REVOKED_DEVICES_THRESHOLD` so historical revoked devices
/// still referenced as `sender_device_id` (`ON DELETE RESTRICT`) do not lock a user out.
pub const MAX_TOTAL_DEVICES_PER_USER: usize = 1024;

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
/// (exact 65 bytes starting with `0x04`) and verifies that the point lies on
/// the NIST P-256 curve and is not the point at infinity.
pub fn validate_p256_public_key_b64(raw: &str, field: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, P256_UNCOMPRESSED_PUBKEY_BYTES, field)?;
    if bytes.len() != P256_UNCOMPRESSED_PUBKEY_BYTES || bytes[0] != 0x04 {
        return Err(format!(
            "{field} must be a 65-byte uncompressed SEC1 P-256 public key (0x04 prefix)"
        ));
    }
    p256::PublicKey::from_sec1_bytes(&bytes)
        .map_err(|_| format!("{field} is not a valid NIST P-256 curve point"))?;
    Ok(raw.to_string())
}

/// Validates a canonical standard-base64 IEEE P1363 ECDSA P-256 signature
/// (exact 64 bytes `r || s`, with `1 <= r < n` and `1 <= s < n`).
pub fn validate_p256_signature_b64(raw: &str, field: &str) -> Result<String, String> {
    let bytes = decode_canonical_b64(raw, P256_P1363_SIGNATURE_BYTES, field)?;
    if bytes.len() != P256_P1363_SIGNATURE_BYTES {
        return Err(format!(
            "{field} must be a 64-byte IEEE P1363 ECDSA P-256 signature"
        ));
    }
    p256::ecdsa::Signature::from_slice(&bytes)
        .map_err(|_| format!("{field} is not a valid NIST P-256 ECDSA signature (r, s out of range)"))?;
    Ok(raw.to_string())
}

/// Canonical domain-separated transcript signed by a user's Root Identity ECDSA P-256
/// private key (`user_identities.identity_pub`) when cross-signing a device registration.
pub fn device_root_signature_message(
    user_id: Uuid,
    device_id: Uuid,
    sign_pub: &str,
    dh_pub: &str,
) -> String {
    format!("messenger:device:v1:{user_id}:{device_id}:{sign_pub}:{dh_pub}")
}

/// Canonical HKDF info label for ECDH P-256 conversation epoch key wrapping.
pub const EPOCH_WRAP_HKDF_INFO: &str = "messenger:wrap:key:v1";

/// Canonical HKDF info label for Recovery Key backup encryption.
pub const RECOVERY_BACKUP_HKDF_INFO: &str = "messenger:backup:key:v1";

/// Canonical HKDF salt for wrapping a conversation epoch key.
pub fn epoch_wrap_hkdf_salt(
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
) -> String {
    format!("messenger:wrap:v1:{conversation_id}:{epoch}:{sender_device_id}:{target_device_id}")
}

/// Canonical AES-256-GCM AAD for wrapping a conversation epoch key.
pub fn epoch_wrap_aad(
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
) -> String {
    format!(
        "e2ee:env:v1:{conversation_id}:{epoch}:{sender_device_id}:{target_device_id}:{ephemeral_pub}"
    )
}

/// Canonical ECDSA P-256 signature transcript for a wrapped conversation epoch envelope.
pub fn epoch_wrap_signature_message(
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
) -> String {
    envelope_signature_message(
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        ephemeral_pub,
        wrapped_key,
    )
}

/// Canonical AES-256-GCM AAD for an `application/x-e2ee-v1` message body.
pub fn message_body_aad(conversation_id: Uuid, epoch: i32, sender_device_id: Uuid) -> String {
    format!("e2ee:msg:v1:{conversation_id}:{epoch}:{sender_device_id}")
}

/// Canonical AES-256-GCM AAD for an encrypted attachment blob.
pub fn attachment_blob_aad(conversation_id: Uuid) -> String {
    format!("e2ee:blob:v1:{conversation_id}")
}

/// Canonical HKDF salt for deriving a user's Recovery Key backup encryption key.
pub fn recovery_backup_hkdf_salt(user_id: Uuid) -> String {
    format!("messenger:backup:v1:{user_id}")
}

/// Canonical AES-256-GCM AAD for an encrypted Recovery Key backup blob.
pub fn recovery_backup_aad(user_id: Uuid) -> String {
    format!("e2ee:backup:v1:{user_id}")
}

/// Computes the symmetric 60-digit Safety Number (`12 × 5`-digit groups) shared by two
/// uncompressed SEC1 P-256 Root Identity public keys.
pub fn compute_safety_number(pub_a: &[u8], pub_b: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut h0_hasher = Sha256::new();
    h0_hasher.update(b"messenger:safety:v1:");
    h0_hasher.update(first);
    h0_hasher.update(second);
    let h0 = h0_hasher.finalize();
    let h1 = Sha256::digest(h0);
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&h0);
    combined[32..].copy_from_slice(&h1);
    let mut groups = Vec::with_capacity(12);
    for i in 0..12 {
        let word = u32::from_be_bytes(combined[i * 4..i * 4 + 4].try_into().unwrap());
        groups.push(format!("{:05}", word % 100_000));
    }
    groups.join(" ")
}

/// Parses a canonical standard-base64 uncompressed SEC1 P-256 public key into a
/// `p256::ecdsa::VerifyingKey` (reusable across batch signature verifications).
pub fn parse_p256_verifying_key_b64(
    raw: &str,
    field: &str,
) -> Result<p256::ecdsa::VerifyingKey, String> {
    let key_bytes = decode_canonical_b64(raw, P256_UNCOMPRESSED_PUBKEY_BYTES, field)?;
    if key_bytes.len() != P256_UNCOMPRESSED_PUBKEY_BYTES || key_bytes[0] != 0x04 {
        return Err(format!(
            "{field} is not a valid uncompressed P-256 public key"
        ));
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&key_bytes)
        .map_err(|_| format!("{field} is not a valid P-256 verifying key"))
}

/// Verifies a device's IEEE P1363 ECDSA P-256 `root_signature` over
/// [`device_root_signature_message`] against the user's published Root Identity public key.
pub fn verify_device_root_signature(
    identity_pub_b64: &str,
    user_id: Uuid,
    device_id: Uuid,
    sign_pub: &str,
    dh_pub: &str,
    root_signature_b64: &str,
) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier as _;

    let verifying_key = parse_p256_verifying_key_b64(identity_pub_b64, "stored identity_pub")?;
    let sig_bytes = decode_canonical_b64(
        root_signature_b64,
        P256_P1363_SIGNATURE_BYTES,
        "root_signature",
    )?;
    let signature = p256::ecdsa::Signature::from_slice(&sig_bytes)
        .map_err(|_| "root_signature is not a valid P-256 ECDSA signature".to_string())?;
    let message = device_root_signature_message(user_id, device_id, sign_pub, dh_pub);
    verifying_key
        .verify(message.as_bytes(), &signature)
        .map_err(|_| "root_signature verification failed against published identity_pub".to_string())
}

/// Canonical domain-separated transcript signed by a sender device's ECDSA P-256
/// private key (`user_devices.sign_pub`) for each conversation key envelope.
pub fn envelope_signature_message(
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
) -> String {
    format!(
        "messenger:env:v1:{conversation_id}:{epoch}:{sender_device_id}:{target_device_id}:{ephemeral_pub}:{wrapped_key}"
    )
}

/// Verifies an envelope's IEEE P1363 ECDSA P-256 `signature` against a pre-parsed
/// sender device `VerifyingKey` over [`envelope_signature_message`].
#[allow(clippy::too_many_arguments)]
pub fn verify_envelope_signature_with_key(
    sender_verifying_key: &p256::ecdsa::VerifyingKey,
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
    signature_b64: &str,
) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier as _;

    let sig_bytes = decode_canonical_b64(signature_b64, P256_P1363_SIGNATURE_BYTES, "signature")?;
    let signature = p256::ecdsa::Signature::from_slice(&sig_bytes)
        .map_err(|_| "signature is not a valid P-256 ECDSA signature".to_string())?;
    let message = envelope_signature_message(
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        ephemeral_pub,
        wrapped_key,
    );
    sender_verifying_key
        .verify(message.as_bytes(), &signature)
        .map_err(|_| "envelope signature verification failed against sender_device.sign_pub".into())
}

/// Verifies an envelope's IEEE P1363 ECDSA P-256 `signature` against the sender
/// device's base64-encoded uncompressed P-256 `sign_pub`.
#[allow(clippy::too_many_arguments)]
pub fn verify_envelope_signature(
    sender_sign_pub_b64: &str,
    conversation_id: Uuid,
    epoch: i32,
    sender_device_id: Uuid,
    target_device_id: Uuid,
    ephemeral_pub: &str,
    wrapped_key: &str,
    signature_b64: &str,
) -> Result<(), String> {
    let verifying_key = parse_p256_verifying_key_b64(sender_sign_pub_b64, "sender_device.sign_pub")?;
    verify_envelope_signature_with_key(
        &verifying_key,
        conversation_id,
        epoch,
        sender_device_id,
        target_device_id,
        ephemeral_pub,
        wrapped_key,
        signature_b64,
    )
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
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    fn signing_key_from_seed(seed: u8) -> SigningKey {
        let mut scalar = [0u8; 32];
        scalar[31] = seed.max(1);
        scalar[0] = seed.wrapping_mul(7).max(1);
        SigningKey::from_slice(&scalar).expect("valid P-256 scalar")
    }

    fn sample_pubkey_b64(seed: u8) -> String {
        let sk = signing_key_from_seed(seed);
        let point = sk.verifying_key().to_sec1_point(false);
        BASE64_STD.encode(point.as_bytes())
    }

    fn sample_sig_b64(seed: u8) -> String {
        let sk = signing_key_from_seed(seed);
        let sig: Signature = sk.sign(b"unit-test-message");
        BASE64_STD.encode(sig.to_bytes())
    }

    #[test]
    fn validates_canonical_p256_public_keys() {
        let valid = sample_pubkey_b64(0x11);
        assert_eq!(
            validate_p256_public_key_b64(&valid, "identity_pub").unwrap(),
            valid
        );

        // Off-curve 65-byte point with 0x04 prefix must be rejected (PR33-H2).
        let mut off_curve = [0x11u8; 65];
        off_curve[0] = 0x04;
        assert!(
            validate_p256_public_key_b64(&BASE64_STD.encode(off_curve), "identity_pub").is_err(),
            "off-curve point must be rejected"
        );

        // Coordinates >= field prime p must be rejected (PR33-H2).
        let mut overflow = [0xFFu8; 65];
        overflow[0] = 0x04;
        assert!(
            validate_p256_public_key_b64(&BASE64_STD.encode(overflow), "identity_pub").is_err(),
            "out-of-field coordinates must be rejected"
        );

        // Wrong prefix (compressed 0x02 instead of uncompressed 0x04)
        let mut compressed = [0x11u8; 65];
        compressed[0] = 0x02;
        assert!(validate_p256_public_key_b64(&BASE64_STD.encode(compressed), "identity_pub").is_err());

        // Wrong length (64 bytes)
        let mut short = [0x11u8; 64];
        short[0] = 0x04;
        assert!(validate_p256_public_key_b64(&BASE64_STD.encode(short), "identity_pub").is_err());

        // Non-canonical whitespace
        assert!(validate_p256_public_key_b64(&format!(" {valid}"), "identity_pub").is_err());
    }

    #[test]
    fn validates_canonical_p256_signatures_and_verifies_root_signature() {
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

        // Out-of-range r >= curve order n must be rejected (PR33-H2).
        let overflow_sig = [0xFFu8; 64];
        assert!(
            validate_p256_signature_b64(&BASE64_STD.encode(overflow_sig), "signature").is_err(),
            "r/s >= n must be rejected"
        );

        // Real ECDSA P-256 device cross-signing verification (PR33-H3).
        let root_sk = signing_key_from_seed(0x05);
        let identity_pub = BASE64_STD.encode(root_sk.verifying_key().to_sec1_point(false).as_bytes());
        let user_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let sign_pub = sample_pubkey_b64(0x06);
        let dh_pub = sample_pubkey_b64(0x07);
        let msg = device_root_signature_message(user_id, device_id, &sign_pub, &dh_pub);
        let root_sig: Signature = root_sk.sign(msg.as_bytes());
        let root_sig_b64 = BASE64_STD.encode(root_sig.to_bytes());

        assert!(
            verify_device_root_signature(
                &identity_pub,
                user_id,
                device_id,
                &sign_pub,
                &dh_pub,
                &root_sig_b64,
            )
            .is_ok()
        );
        // Tampering device_id, sign_pub, or dh_pub must fail verification.
        assert!(
            verify_device_root_signature(
                &identity_pub,
                user_id,
                Uuid::new_v4(),
                &sign_pub,
                &dh_pub,
                &root_sig_b64,
            )
            .is_err()
        );
        assert!(
            verify_device_root_signature(
                &identity_pub,
                user_id,
                device_id,
                &sample_pubkey_b64(0x08),
                &dh_pub,
                &root_sig_b64,
            )
            .is_err()
        );
    }

    #[test]
    fn verifies_envelope_signature_against_sender_device_sign_pub() {
        let sender_sk = signing_key_from_seed(0x21);
        let sender_pub = BASE64_STD.encode(sender_sk.verifying_key().to_sec1_point(false).as_bytes());
        let other_pub = sample_pubkey_b64(0x22);
        let conv_id = Uuid::new_v4();
        let sender_dev = Uuid::new_v4();
        let target_dev = Uuid::new_v4();
        let eph_pub = sample_pubkey_b64(0x31);
        let wrapped = BASE64_STD.encode([0x55u8; 60]);

        let msg = envelope_signature_message(conv_id, 2, sender_dev, target_dev, &eph_pub, &wrapped);
        let sig: p256::ecdsa::Signature = sender_sk.sign(msg.as_bytes());
        let sig_b64 = BASE64_STD.encode(sig.to_bytes());

        assert!(
            verify_envelope_signature(
                &sender_pub,
                conv_id,
                2,
                sender_dev,
                target_dev,
                &eph_pub,
                &wrapped,
                &sig_b64,
            )
            .is_ok()
        );
        // Wrong signing key, tampered epoch, tampered target, or tampered wrapped key must fail.
        assert!(
            verify_envelope_signature(
                &other_pub,
                conv_id,
                2,
                sender_dev,
                target_dev,
                &eph_pub,
                &wrapped,
                &sig_b64,
            )
            .is_err()
        );
        assert!(
            verify_envelope_signature(
                &sender_pub,
                conv_id,
                3,
                sender_dev,
                target_dev,
                &eph_pub,
                &wrapped,
                &sig_b64,
            )
            .is_err()
        );
        assert!(
            verify_envelope_signature(
                &sender_pub,
                conv_id,
                2,
                sender_dev,
                Uuid::new_v4(),
                &eph_pub,
                &wrapped,
                &sig_b64,
            )
            .is_err()
        );
        assert!(
            verify_envelope_signature(
                &sender_pub,
                conv_id,
                2,
                sender_dev,
                target_dev,
                &eph_pub,
                &BASE64_STD.encode([0x66u8; 60]),
                &sig_b64,
            )
            .is_err()
        );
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
        // Unicode Tags and Variation Selectors Supplement rejected (PR33-L3).
        assert!(sanitize_device_label("Device\u{E0041}").is_err());
        assert!(sanitize_device_label("Device\u{E0100}").is_err());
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
