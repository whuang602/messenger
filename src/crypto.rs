use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce, Tag};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::models::sha256_hex;

/// Minimum accepted password length in bytes.
pub const MIN_PASSWORD_LEN: usize = 8;
/// Maximum accepted password length in bytes (prevents DoS on password hashing).
pub const MAX_PASSWORD_LEN: usize = 128;

/// Prefix marking a legacy v1 AES-256-GCM encrypted message body stored in PostgreSQL and `db-engine`.
pub const ENCRYPTED_BODY_PREFIX: &str = "enc:v1:";
/// Prefix marking a key-versioned v2 AES-256-GCM encrypted message body (`enc:v2:<kid>:<b64>`).
pub const ENCRYPTED_BODY_V2_PREFIX: &str = "enc:v2:";
/// Reserved namespace prefix for all current and future server-side encrypted message formats.
pub const ENCRYPTED_BODY_NAMESPACE_PREFIX: &str = "enc:";
/// Reserved namespace prefix for all current and future escaped plaintext message formats.
pub const RAW_BODY_NAMESPACE_PREFIX: &str = "raw:";
/// Prefix escaping literal plaintext bodies that start with `enc:` or `raw:`
/// when encryption at rest is disabled, preventing prefix-injection read errors across
/// current (`enc:v1:`, `enc:v2:`, `raw:v1:`) and future format versions.
pub const PLAINTEXT_BODY_ESCAPE_PREFIX: &str = "raw:v1:";
/// 5-byte magic header marking a legacy v1 AES-256-GCM encrypted attachment payload.
/// Chosen so it never collides with PNG, JPEG, GIF, or WebP magic headers.
pub const ENCRYPTED_ATTACHMENT_MAGIC: &[u8; 5] = b"MENC\x01";
/// 5-byte magic header marking a key-versioned v2 AES-256-GCM encrypted attachment payload
/// (`MENC\x02<kid_len:u8><kid_bytes><nonce_12B><ciphertext>`).
pub const ENCRYPTED_ATTACHMENT_V2_MAGIC: &[u8; 5] = b"MENC\x02";
/// 5-byte magic header escaping unencrypted binary attachments (e.g. opaque E2EE `/blobs`)
/// whose raw bytes start with reserved `MENC` or `MRAW` prefixes when encryption at rest is off.
pub const PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC: &[u8; 5] = b"MRAW\x01";
const ATTACHMENT_ENCRYPTED_NAMESPACE: &[u8; 4] = b"MENC";
const ATTACHMENT_ESCAPE_NAMESPACE: &[u8; 4] = b"MRAW";
/// Implicit key ID used for legacy `DATA_ENCRYPTION_KEY` configurations and `enc:v1:` / `MENC\x01` rows.
pub const LEGACY_KEY_ID: &str = "v1";
/// Maximum permitted length in ASCII bytes for an at-rest encryption key ID (`<kid>`).
pub const MAX_KEY_ID_LEN: usize = 32;
const AES_GCM_NONCE_LEN: usize = 12;

/// Validates an at-rest encryption key ID (`1..=32` ASCII characters from `[A-Za-z0-9_-]`).
pub fn validate_key_id(kid: &str) -> Result<(), String> {
    if kid.is_empty() || kid.len() > MAX_KEY_ID_LEN {
        return Err(format!(
            "encryption key id must be 1..={MAX_KEY_ID_LEN} ASCII characters"
        ));
    }
    if !kid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "encryption key id {kid:?} may only contain ASCII letters, digits, '_' or '-'"
        ));
    }
    Ok(())
}

/// Escapes plaintext message bodies before storing them unencrypted so user-supplied text
/// beginning with `enc:` or `raw:` can never be confused with current or future storage prefixes.
pub fn encode_plaintext_body_for_storage(plaintext: &str) -> String {
    if plaintext.starts_with(ENCRYPTED_BODY_NAMESPACE_PREFIX)
        || plaintext.starts_with(RAW_BODY_NAMESPACE_PREFIX)
    {
        format!("{PLAINTEXT_BODY_ESCAPE_PREFIX}{plaintext}")
    } else {
        plaintext.to_string()
    }
}

/// Escapes raw binary attachment bytes before storing them unencrypted when encryption at
/// rest is disabled, so opaque uploads (such as E2EE `/blobs` ciphertext) starting with
/// `MENC` or `MRAW` can never collide with server-side at-rest encryption headers.
pub fn escape_plaintext_attachment_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.starts_with(ATTACHMENT_ENCRYPTED_NAMESPACE)
        || raw.starts_with(ATTACHMENT_ESCAPE_NAMESPACE)
    {
        let mut escaped = Vec::with_capacity(PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC.len() + raw.len());
        escaped.extend_from_slice(PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC);
        escaped.extend_from_slice(raw);
        escaped
    } else {
        raw.to_vec()
    }
}

/// Validates user password constraints before hashing.
pub fn validate_password(password: &str) -> Result<(), String> {
    if password.contains('\0') {
        return Err("password must not contain NUL bytes".into());
    }
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(format!(
            "password must be at most {MAX_PASSWORD_LEN} bytes"
        ));
    }
    if password.trim().is_empty() {
        return Err("password must not be blank".into());
    }
    Ok(())
}

fn argon2_instance() -> Argon2<'static> {
    // OWASP-recommended Argon2id baseline (19 MiB RAM, 2 iterations, 1 lane).
    let params = Params::new(19_456, 2, 1, None).expect("valid Argon2id parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password with Argon2id and a fresh 128-bit cryptographic salt from OS CSPRNG.
///
/// Call this inside `tokio::task::spawn_blocking` from async handlers.
pub fn hash_password(password: &str) -> Result<String, String> {
    validate_password(password)?;
    argon2_instance()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| format!("password hashing failed: {e}"))
}

/// Verifies `password` against an Argon2id PHC hash string in constant time, rejecting
/// tampered/non-Argon2id/out-of-bounds PHC parameter sets before invoking the KDF.
///
/// Call this inside `tokio::task::spawn_blocking` from async handlers.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    if password.len() > MAX_PASSWORD_LEN || password.is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return false;
    }
    if parsed.version != Some(Version::V0x13 as u32) {
        return false;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    if !(8_192..=65_536).contains(&params.m_cost())
        || !(1..=10).contains(&params.t_cost())
        || !(1..=4).contains(&params.p_cost())
    {
        return false;
    }
    let Some(ref salt) = parsed.salt else {
        return false;
    };
    if salt.as_ref().len() < 16 {
        return false;
    }
    let Some(ref hash) = parsed.hash else {
        return false;
    };
    if hash.len() != 32 {
        return false;
    }
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

static DUMMY_HASH: OnceLock<String> = OnceLock::new();

fn dummy_hash() -> &'static str {
    DUMMY_HASH.get_or_init(|| {
        hash_password("messenger-dummy-timing-shield").expect("hash dummy password")
    })
}

/// Pre-computes the dummy Argon2id timing-shield hash at server startup so the very first
/// unknown-user login has the same latency as subsequent ones.
pub fn warm_up_dummy_hash() {
    let _ = dummy_hash();
}

/// Runs a dummy Argon2id verification so login latency is uniform even when the
/// requested username does not exist (mitigates timing-based user enumeration).
pub fn dummy_verify_password(password: &str) {
    let _ = verify_password(password, dummy_hash());
}

/// Generates a 256-bit cryptographically random URL-safe bearer session token from OS CSPRNG.
pub fn generate_session_token() -> String {
    let raw: Zeroizing<[u8; 32]> = Zeroizing::new(Key::<Aes256Gcm>::generate().into());
    BASE64_URL.encode(&raw[..])
}

/// Hashes a raw bearer session token with SHA-256 for storage at rest in PostgreSQL
/// and `db-engine` so a raw database dump cannot hijack active sessions.
pub fn hash_session_token(raw_token: &str) -> String {
    sha256_hex(raw_token.as_bytes())
}

/// Symmetric AES-256-GCM cipher for encrypting message bodies and image attachments at rest.
///
/// The expanded AES key schedule is held inside an `Arc<Aes256Gcm>` compiled with the
/// `aes-gcm/zeroize` feature so key material is wiped on drop and not re-expanded on the
/// stack per call.
#[derive(Clone)]
pub struct DataCipher {
    cipher: Arc<Aes256Gcm>,
}

impl fmt::Debug for DataCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataCipher([REDACTED])")
    }
}

impl DataCipher {
    /// Constructs a `DataCipher` from a borrowed 32-byte key without copying the key
    /// onto the stack prior to key-schedule expansion.
    pub fn from_key_ref(key: &[u8; 32]) -> Self {
        let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte AES-256 key");
        Self {
            cipher: Arc::new(cipher),
        }
    }

    /// Constructs a `DataCipher` from a 32-byte key (zeroizing the input buffer).
    pub fn from_bytes(key: [u8; 32]) -> Self {
        let key = Zeroizing::new(key);
        Self::from_key_ref(&key)
    }

    /// Parses a 32-byte key from either 64 hexadecimal characters or standard/URL-safe base64.
    pub fn from_encoded(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut key = Zeroizing::new([0u8; 32]);
            for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let s = std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8 in hex key")?;
                key[idx] = u8::from_str_radix(s, 16)
                    .map_err(|_| "DATA_ENCRYPTION_KEY contains invalid hex")?;
            }
            return Ok(Self::from_key_ref(&key));
        }
        let decoded = Zeroizing::new(
            BASE64_STD
                .decode(trimmed)
                .or_else(|_| BASE64_URL.decode(trimmed))
                .map_err(|_| {
                    "DATA_ENCRYPTION_KEY must be a 32-byte key encoded as 64 hex chars or base64"
                        .to_string()
                })?,
        );
        if decoded.len() != 32 {
            return Err("DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)".into());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        Ok(Self::from_key_ref(&key))
    }

    /// Encrypts a message body using AES-256-GCM with AAD bound to `(message_id, conversation_id)`.
    pub fn encrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        plaintext: &str,
    ) -> Result<String, String> {
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::try_generate()
            .map_err(|_| "OS cryptographic RNG unavailable for message nonce".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v1(b"msg:v1:", message_id, conversation_id, &mut aad_buf);
        let pt = plaintext.as_bytes();
        let mut combined = vec![0u8; AES_GCM_NONCE_LEN + pt.len() + 16];
        combined[..AES_GCM_NONCE_LEN].copy_from_slice(&nonce);
        let ct_end = AES_GCM_NONCE_LEN + pt.len();
        let inout = InOutBuf::new(pt, &mut combined[AES_GCM_NONCE_LEN..ct_end])
            .expect("matching plaintext/ciphertext slice lengths");
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, inout)
            .map_err(|_| "AES-256-GCM encryption failed for message body".to_string())?;
        combined[ct_end..].copy_from_slice(&tag);
        let b64_len = base64::encoded_len(combined.len(), true).unwrap_or(0);
        let mut out = String::with_capacity(ENCRYPTED_BODY_PREFIX.len() + b64_len);
        out.push_str(ENCRYPTED_BODY_PREFIX);
        BASE64_STD.encode_string(&combined, &mut out);
        Ok(out)
    }

    /// Decrypts a stored v1 message body. Escaped `raw:v1:` and legacy unencrypted strings pass through.
    /// Rejects v2 ciphertexts (`enc:v2:`) fail-closed; use [`DataKeyRing::decrypt_message_body`].
    pub fn decrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        stored: &str,
    ) -> Result<String, String> {
        if let Some(raw) = stored.strip_prefix(PLAINTEXT_BODY_ESCAPE_PREFIX) {
            return Ok(raw.to_string());
        }
        if stored.starts_with(ENCRYPTED_BODY_V2_PREFIX) {
            return Err("v2 encrypted message body requires DataKeyRing::decrypt_message_body".into());
        }
        let Some(encoded) = stored.strip_prefix(ENCRYPTED_BODY_PREFIX) else {
            if stored.starts_with("enc:") || stored.starts_with("raw:") {
                return Err("unrecognized reserved storage prefix in message body".into());
            }
            return Ok(stored.to_string());
        };
        let mut combined = BASE64_STD
            .decode(encoded)
            .map_err(|_| "corrupted encrypted message body (invalid base64)".to_string())?;
        if combined.len() < AES_GCM_NONCE_LEN + 16 {
            return Err("corrupted encrypted message body (truncated)".into());
        }
        let nonce = Nonce::try_from(&combined[..AES_GCM_NONCE_LEN])
            .map_err(|_| "corrupted encrypted message body (invalid nonce)".to_string())?;
        let ct_end = combined.len() - 16;
        let tag = Tag::try_from(&combined[ct_end..])
            .map_err(|_| "corrupted encrypted message body (invalid tag)".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v1(b"msg:v1:", message_id, conversation_id, &mut aad_buf);
        self.cipher
            .decrypt_inout_detached(
                &nonce,
                aad,
                InOutBuf::from(&mut combined[AES_GCM_NONCE_LEN..ct_end]),
                &tag,
            )
            .map_err(|_| {
                "failed to decrypt message body (wrong DATA_ENCRYPTION_KEY or tampered data)"
                    .to_string()
            })?;
        let pt_len = ct_end - AES_GCM_NONCE_LEN;
        combined.copy_within(AES_GCM_NONCE_LEN..ct_end, 0);
        combined[pt_len..ct_end].zeroize();
        combined.truncate(pt_len);
        String::from_utf8(combined)
            .map_err(|_| "decrypted message body is not valid UTF-8".to_string())
    }

    /// Encrypts raw binary attachment bytes using AES-256-GCM with AAD bound to `(attachment_id, conversation_id)`.
    pub fn encrypt_attachment_bytes(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::try_generate()
            .map_err(|_| "OS cryptographic RNG unavailable for attachment nonce".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v1(b"att:v1:", attachment_id, conversation_id, &mut aad_buf);
        let header_len = ENCRYPTED_ATTACHMENT_MAGIC.len() + AES_GCM_NONCE_LEN;
        let ct_end = header_len + raw.len();
        let mut out = vec![0u8; ct_end + 16];
        out[..ENCRYPTED_ATTACHMENT_MAGIC.len()].copy_from_slice(ENCRYPTED_ATTACHMENT_MAGIC);
        out[ENCRYPTED_ATTACHMENT_MAGIC.len()..header_len].copy_from_slice(&nonce);
        let inout = InOutBuf::new(raw, &mut out[header_len..ct_end])
            .expect("matching attachment plaintext/ciphertext slice lengths");
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, inout)
            .map_err(|_| "AES-256-GCM encryption failed for attachment".to_string())?;
        out[ct_end..].copy_from_slice(&tag);
        Ok(out)
    }

    /// Decrypts stored v1 attachment bytes. Unwraps `MRAW\x01` escaped plaintext payloads
    /// and passes through legacy unencrypted image payloads unchanged.
    /// Rejects v2 ciphertexts (`MENC\x02`) and unknown `MENC`/`MRAW` versions fail-closed.
    pub fn decrypt_attachment_bytes(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        stored: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.decrypt_attachment_bytes_in_place(attachment_id, conversation_id, stored.to_vec())
    }

    /// Decrypts an owned stored v1 attachment buffer in place without allocating a second
    /// multi-MiB copy. Unwraps `MRAW\x01` escaped plaintext payloads and rejects v2
    /// ciphertexts (`MENC\x02`) and unknown `MENC`/`MRAW` versions fail-closed.
    pub fn decrypt_attachment_bytes_in_place(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        mut stored: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if stored.starts_with(PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC) {
            stored.drain(..PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC.len());
            return Ok(stored);
        }
        if stored.starts_with(ATTACHMENT_ESCAPE_NAMESPACE) {
            return Err("unrecognized reserved MRAW header in attachment payload".into());
        }
        if stored.starts_with(ENCRYPTED_ATTACHMENT_V2_MAGIC) {
            return Err(
                "v2 encrypted attachment payload requires DataKeyRing::decrypt_attachment_bytes"
                    .into(),
            );
        }
        if !stored.starts_with(ENCRYPTED_ATTACHMENT_MAGIC) {
            if stored.starts_with(ATTACHMENT_ENCRYPTED_NAMESPACE) {
                return Err("unrecognized reserved MENC header in attachment payload".into());
            }
            return Ok(stored);
        }
        let header_len = ENCRYPTED_ATTACHMENT_MAGIC.len() + AES_GCM_NONCE_LEN;
        if stored.len() < header_len + 16 {
            return Err("corrupted encrypted attachment payload (truncated)".into());
        }
        let nonce = Nonce::try_from(&stored[ENCRYPTED_ATTACHMENT_MAGIC.len()..header_len])
            .map_err(|_| "corrupted encrypted attachment payload (invalid nonce)".to_string())?;
        let ct_end = stored.len() - 16;
        let tag = Tag::try_from(&stored[ct_end..])
            .map_err(|_| "corrupted encrypted attachment payload (invalid tag)".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v1(b"att:v1:", attachment_id, conversation_id, &mut aad_buf);
        self.cipher
            .decrypt_inout_detached(
                &nonce,
                aad,
                InOutBuf::from(&mut stored[header_len..ct_end]),
                &tag,
            )
            .map_err(|_| {
                "failed to decrypt attachment (wrong DATA_ENCRYPTION_KEY or tampered data)"
                    .to_string()
            })?;
        let pt_len = ct_end - header_len;
        stored.copy_within(header_len..ct_end, 0);
        stored[pt_len..ct_end].zeroize();
        stored.truncate(pt_len);
        Ok(stored)
    }

    fn encrypt_message_body_v2(
        &self,
        kid: &str,
        message_id: Uuid,
        conversation_id: Uuid,
        plaintext: &str,
    ) -> Result<String, String> {
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::try_generate()
            .map_err(|_| "OS cryptographic RNG unavailable for message nonce".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v2(b"msg:v2:", kid, message_id, conversation_id, &mut aad_buf);
        let pt = plaintext.as_bytes();
        let mut combined = vec![0u8; AES_GCM_NONCE_LEN + pt.len() + 16];
        combined[..AES_GCM_NONCE_LEN].copy_from_slice(&nonce);
        let ct_end = AES_GCM_NONCE_LEN + pt.len();
        let inout = InOutBuf::new(pt, &mut combined[AES_GCM_NONCE_LEN..ct_end])
            .expect("matching plaintext/ciphertext slice lengths");
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, inout)
            .map_err(|_| "AES-256-GCM encryption failed for message body".to_string())?;
        combined[ct_end..].copy_from_slice(&tag);
        let b64_len = base64::encoded_len(combined.len(), true).unwrap_or(0);
        let mut out = String::with_capacity(ENCRYPTED_BODY_V2_PREFIX.len() + kid.len() + 1 + b64_len);
        out.push_str(ENCRYPTED_BODY_V2_PREFIX);
        out.push_str(kid);
        out.push(':');
        BASE64_STD.encode_string(&combined, &mut out);
        Ok(out)
    }

    fn decrypt_message_body_v2_payload(
        &self,
        kid: &str,
        message_id: Uuid,
        conversation_id: Uuid,
        encoded: &str,
    ) -> Result<String, String> {
        let mut combined = BASE64_STD
            .decode(encoded)
            .map_err(|_| "corrupted v2 encrypted message body (invalid base64)".to_string())?;
        if combined.len() < AES_GCM_NONCE_LEN + 16 {
            return Err("corrupted v2 encrypted message body (truncated)".into());
        }
        let nonce = Nonce::try_from(&combined[..AES_GCM_NONCE_LEN])
            .map_err(|_| "corrupted v2 encrypted message body (invalid nonce)".to_string())?;
        let ct_end = combined.len() - 16;
        let tag = Tag::try_from(&combined[ct_end..])
            .map_err(|_| "corrupted v2 encrypted message body (invalid tag)".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v2(b"msg:v2:", kid, message_id, conversation_id, &mut aad_buf);
        self.cipher
            .decrypt_inout_detached(
                &nonce,
                aad,
                InOutBuf::from(&mut combined[AES_GCM_NONCE_LEN..ct_end]),
                &tag,
            )
            .map_err(|_| {
                format!(
                    "failed to decrypt v2 message body for key id '{kid}' (wrong key or tampered data)"
                )
            })?;
        let pt_len = ct_end - AES_GCM_NONCE_LEN;
        combined.copy_within(AES_GCM_NONCE_LEN..ct_end, 0);
        combined[pt_len..ct_end].zeroize();
        combined.truncate(pt_len);
        String::from_utf8(combined)
            .map_err(|_| "decrypted message body is not valid UTF-8".to_string())
    }

    fn encrypt_attachment_bytes_v2(
        &self,
        kid: &str,
        attachment_id: Uuid,
        conversation_id: Uuid,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        let kid_bytes = kid.as_bytes();
        let kid_len = u8::try_from(kid_bytes.len())
            .map_err(|_| "encryption key id exceeds 255 bytes".to_string())?;
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::try_generate()
            .map_err(|_| "OS cryptographic RNG unavailable for attachment nonce".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v2(b"att:v2:", kid, attachment_id, conversation_id, &mut aad_buf);
        let header_len =
            ENCRYPTED_ATTACHMENT_V2_MAGIC.len() + 1 + kid_bytes.len() + AES_GCM_NONCE_LEN;
        let ct_end = header_len + raw.len();
        let mut out = vec![0u8; ct_end + 16];
        let mut pos = 0;
        out[pos..pos + ENCRYPTED_ATTACHMENT_V2_MAGIC.len()]
            .copy_from_slice(ENCRYPTED_ATTACHMENT_V2_MAGIC);
        pos += ENCRYPTED_ATTACHMENT_V2_MAGIC.len();
        out[pos] = kid_len;
        pos += 1;
        out[pos..pos + kid_bytes.len()].copy_from_slice(kid_bytes);
        pos += kid_bytes.len();
        out[pos..pos + AES_GCM_NONCE_LEN].copy_from_slice(&nonce);
        let inout = InOutBuf::new(raw, &mut out[header_len..ct_end])
            .expect("matching attachment plaintext/ciphertext slice lengths");
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, inout)
            .map_err(|_| "AES-256-GCM encryption failed for attachment".to_string())?;
        out[ct_end..].copy_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_attachment_bytes_v2_in_place(
        &self,
        kid: &str,
        attachment_id: Uuid,
        conversation_id: Uuid,
        nonce_offset: usize,
        mut stored: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let ct_start = nonce_offset + AES_GCM_NONCE_LEN;
        if stored.len() < ct_start + 16 {
            return Err("corrupted v2 encrypted attachment payload (truncated)".into());
        }
        let nonce = Nonce::try_from(&stored[nonce_offset..ct_start])
            .map_err(|_| "corrupted v2 encrypted attachment payload (invalid nonce)".to_string())?;
        let ct_end = stored.len() - 16;
        let tag = Tag::try_from(&stored[ct_end..])
            .map_err(|_| "corrupted v2 encrypted attachment payload (invalid tag)".to_string())?;
        let mut aad_buf = [0u8; 128];
        let aad = format_aad_v2(b"att:v2:", kid, attachment_id, conversation_id, &mut aad_buf);
        self.cipher
            .decrypt_inout_detached(
                &nonce,
                aad,
                InOutBuf::from(&mut stored[ct_start..ct_end]),
                &tag,
            )
            .map_err(|_| {
                format!(
                    "failed to decrypt v2 attachment for key id '{kid}' (wrong key or tampered data)"
                )
            })?;
        let pt_len = ct_end - ct_start;
        stored.copy_within(ct_start..ct_end, 0);
        stored[pt_len..ct_end].zeroize();
        stored.truncate(pt_len);
        Ok(stored)
    }
}

#[inline]
fn format_aad_v1<'a>(
    prefix: &[u8],
    id1: Uuid,
    id2: Uuid,
    buf: &'a mut [u8; 128],
) -> &'a [u8] {
    let mut pos = 0;
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let _ = id1.as_hyphenated().encode_lower(&mut buf[pos..pos + 36]);
    pos += 36;
    buf[pos] = b':';
    pos += 1;
    let _ = id2.as_hyphenated().encode_lower(&mut buf[pos..pos + 36]);
    pos += 36;
    &buf[..pos]
}

#[inline]
fn format_aad_v2<'a>(
    prefix: &[u8],
    kid: &str,
    id1: Uuid,
    id2: Uuid,
    buf: &'a mut [u8; 128],
) -> &'a [u8] {
    let mut pos = 0;
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let kb = kid.as_bytes();
    buf[pos..pos + kb.len()].copy_from_slice(kb);
    pos += kb.len();
    buf[pos] = b':';
    pos += 1;
    let _ = id1.as_hyphenated().encode_lower(&mut buf[pos..pos + 36]);
    pos += 36;
    buf[pos] = b':';
    pos += 1;
    let _ = id2.as_hyphenated().encode_lower(&mut buf[pos..pos + 36]);
    pos += 36;
    &buf[..pos]
}

struct DataKeyRingInner {
    active_kid: String,
    active_cipher: DataCipher,
    active_message_prefix: String,
    active_attachment_prefix: Vec<u8>,
    keys: HashMap<String, DataCipher>,
}

/// Key-versioned AES-256-GCM key ring for zero-downtime at-rest key rotation.
///
/// The first entry in `DATA_ENCRYPTION_KEYS` is the `active_kid` used for all new writes
/// (`enc:v2:<kid>:` / `MENC\x02<kid_len><kid>`). Remaining entries are read-only decrypt
/// keys used to read rows written under previous keys (including legacy `enc:v1:` / `MENC\x01`
/// rows when key ID `"v1"` is present in the ring).
#[derive(Clone)]
pub struct DataKeyRing {
    inner: Arc<DataKeyRingInner>,
}

impl fmt::Debug for DataKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataKeyRing")
            .field("active_kid", &self.inner.active_kid)
            .field("key_ids", &self.key_ids())
            .finish()
    }
}

impl DataKeyRing {
    fn build_inner(active_kid: String, keys: HashMap<String, DataCipher>) -> Self {
        let active_cipher = keys
            .get(&active_kid)
            .expect("active_kid always exists in DataKeyRing")
            .clone();
        let active_message_prefix = format!("{ENCRYPTED_BODY_V2_PREFIX}{active_kid}:");
        let kid_bytes = active_kid.as_bytes();
        let mut active_attachment_prefix =
            Vec::with_capacity(ENCRYPTED_ATTACHMENT_V2_MAGIC.len() + 1 + kid_bytes.len());
        active_attachment_prefix.extend_from_slice(ENCRYPTED_ATTACHMENT_V2_MAGIC);
        active_attachment_prefix.push(kid_bytes.len() as u8);
        active_attachment_prefix.extend_from_slice(kid_bytes);
        Self {
            inner: Arc::new(DataKeyRingInner {
                active_kid,
                active_cipher,
                active_message_prefix,
                active_attachment_prefix,
                keys,
            }),
        }
    }

    /// Builds a key ring from an ordered `(kid, cipher)` list. The first entry becomes the
    /// active write key; duplicate or invalid key IDs are rejected.
    pub fn from_entries(entries: Vec<(String, DataCipher)>) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("DATA_ENCRYPTION_KEYS must contain at least one key entry".into());
        }
        let mut active_kid = None;
        let mut keys = HashMap::with_capacity(entries.len());
        for (kid, cipher) in entries {
            validate_key_id(&kid)?;
            if keys.contains_key(&kid) {
                return Err(format!("duplicate encryption key id '{kid}' in DATA_ENCRYPTION_KEYS"));
            }
            if active_kid.is_none() {
                active_kid = Some(kid.clone());
            }
            keys.insert(kid, cipher);
        }
        Ok(Self::build_inner(
            active_kid.expect("non-empty entries checked above"),
            keys,
        ))
    }

    /// Wraps a single legacy `DataCipher` (`DATA_ENCRYPTION_KEY`) under key ID `"v1"`.
    pub fn from_legacy_cipher(cipher: DataCipher) -> Self {
        let mut keys = HashMap::with_capacity(1);
        keys.insert(LEGACY_KEY_ID.to_string(), cipher);
        Self::build_inner(LEGACY_KEY_ID.to_string(), keys)
    }

    /// Parses `DATA_ENCRYPTION_KEYS="k2:<64-hex-or-b64>,k1:<64-hex-or-b64>"`.
    ///
    /// Error messages never echo raw key material.
    pub fn from_env_spec(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("DATA_ENCRYPTION_KEYS must not be empty".into());
        }
        let mut entries = Vec::new();
        for (idx, part) in trimmed.split(',').enumerate() {
            let entry = part.trim();
            if entry.is_empty() {
                return Err(format!(
                    "DATA_ENCRYPTION_KEYS contains an empty entry at position {}",
                    idx + 1
                ));
            }
            let Some((raw_kid, raw_key)) = entry.split_once(':') else {
                return Err(format!(
                    "DATA_ENCRYPTION_KEYS entry at position {} must have format '<kid>:<key>'",
                    idx + 1
                ));
            };
            let kid = raw_kid.trim();
            validate_key_id(kid).map_err(|_| {
                format!(
                    "DATA_ENCRYPTION_KEYS entry at position {} has an invalid key id (must be 1..={MAX_KEY_ID_LEN} ASCII chars from [A-Za-z0-9_-])",
                    idx + 1
                )
            })?;
            let cipher = DataCipher::from_encoded(raw_key).map_err(|_| {
                format!(
                    "DATA_ENCRYPTION_KEYS entry '{kid}' must be a 32-byte key encoded as 64 hex chars or base64"
                )
            })?;
            entries.push((kid.to_string(), cipher));
        }
        Self::from_entries(entries)
    }

    /// Returns the active write key ID.
    pub fn active_kid(&self) -> &str {
        &self.inner.active_kid
    }

    /// Returns all configured key IDs sorted deterministically.
    pub fn key_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.inner.keys.keys().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }

    /// Returns `true` if `kid` is present in this key ring.
    pub fn contains_key_id(&self, kid: &str) -> bool {
        self.inner.keys.contains_key(kid)
    }

    /// Exact stored message prefix written by the active key (`enc:v2:<active_kid>:`).
    pub fn active_message_prefix(&self) -> String {
        self.inner.active_message_prefix.clone()
    }

    /// Exact stored attachment header prefix written by the active key (`MENC\x02<len><active_kid>`).
    pub fn active_attachment_prefix(&self) -> Vec<u8> {
        self.inner.active_attachment_prefix.clone()
    }

    /// Returns `true` when `stored` already uses the active v2 key prefix.
    pub fn is_message_on_active_key(&self, stored: &str) -> bool {
        stored.starts_with(&self.inner.active_message_prefix)
    }

    /// Returns `true` when `stored` already uses the active v2 attachment header prefix.
    pub fn is_attachment_on_active_key(&self, stored: &[u8]) -> bool {
        stored.starts_with(&self.inner.active_attachment_prefix)
    }

    /// Encrypts a message body under `active_kid` using format `enc:v2:<kid>:<b64>`
    /// and AAD `msg:v2:{kid}:{message_id}:{conversation_id}`.
    pub fn encrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        plaintext: &str,
    ) -> Result<String, String> {
        self.inner.active_cipher.encrypt_message_body_v2(
            &self.inner.active_kid,
            message_id,
            conversation_id,
            plaintext,
        )
    }

    /// Decrypts a stored message body (`raw:v1:`, `enc:v2:<kid>:`, legacy `enc:v1:`, or plaintext).
    pub fn decrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        stored: &str,
    ) -> Result<String, String> {
        if let Some(raw) = stored.strip_prefix(PLAINTEXT_BODY_ESCAPE_PREFIX) {
            return Ok(raw.to_string());
        }
        if let Some(rest) = stored.strip_prefix(ENCRYPTED_BODY_V2_PREFIX) {
            let Some((kid, encoded)) = rest.split_once(':') else {
                return Err("corrupted v2 encrypted message body (missing key id)".into());
            };
            validate_key_id(kid)?;
            let cipher = if kid == self.inner.active_kid {
                &self.inner.active_cipher
            } else {
                self.inner.keys.get(kid).ok_or_else(|| {
                    format!(
                        "unknown encryption key id '{kid}' for message body; include it in DATA_ENCRYPTION_KEYS"
                    )
                })?
            };
            return cipher.decrypt_message_body_v2_payload(kid, message_id, conversation_id, encoded);
        }
        if stored.starts_with(ENCRYPTED_BODY_PREFIX) {
            let cipher = self.inner.keys.get(LEGACY_KEY_ID).ok_or_else(|| {
                format!(
                    "stored message uses legacy v1 encryption; include key id '{LEGACY_KEY_ID}' in DATA_ENCRYPTION_KEYS or set DATA_ENCRYPTION_KEY"
                )
            })?;
            return cipher.decrypt_message_body(message_id, conversation_id, stored);
        }
        if stored.starts_with("enc:") || stored.starts_with("raw:") {
            return Err("unrecognized reserved storage prefix in message body".into());
        }
        Ok(stored.to_string())
    }

    /// Encrypts raw binary attachment bytes under `active_kid` using format
    /// `MENC\x02<kid_len:u8><kid><nonce_12B><ct>` and AAD `att:v2:{kid}:{attachment_id}:{conversation_id}`.
    pub fn encrypt_attachment_bytes(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.inner.active_cipher.encrypt_attachment_bytes_v2(
            &self.inner.active_kid,
            attachment_id,
            conversation_id,
            raw,
        )
    }

    /// Decrypts stored attachment bytes (`MRAW\x01` escaped plaintext, `MENC\x02...`,
    /// legacy `MENC\x01...`, or raw plaintext).
    pub fn decrypt_attachment_bytes(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        stored: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.decrypt_attachment_bytes_in_place(attachment_id, conversation_id, stored.to_vec())
    }

    /// Decrypts an owned stored attachment buffer (`MRAW\x01` escaped plaintext, `MENC\x02...`,
    /// legacy `MENC\x01...`, or raw plaintext) in place without allocating a second multi-MiB buffer.
    pub fn decrypt_attachment_bytes_in_place(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        mut stored: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if stored.starts_with(PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC) {
            stored.drain(..PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC.len());
            return Ok(stored);
        }
        if stored.starts_with(ATTACHMENT_ESCAPE_NAMESPACE) {
            return Err("unrecognized reserved MRAW header in attachment payload".into());
        }
        if stored.starts_with(ENCRYPTED_ATTACHMENT_V2_MAGIC) {
            let magic_len = ENCRYPTED_ATTACHMENT_V2_MAGIC.len();
            if stored.len() <= magic_len {
                return Err(
                    "corrupted v2 encrypted attachment payload (missing key id length)".into(),
                );
            }
            let kid_len = usize::from(stored[magic_len]);
            let header_end = magic_len + 1 + kid_len;
            if kid_len == 0 || kid_len > MAX_KEY_ID_LEN || stored.len() < header_end {
                return Err(
                    "corrupted v2 encrypted attachment payload (invalid key id header)".into(),
                );
            }
            let mut kid_buf = [0u8; MAX_KEY_ID_LEN];
            kid_buf[..kid_len].copy_from_slice(&stored[magic_len + 1..header_end]);
            let kid = std::str::from_utf8(&kid_buf[..kid_len]).map_err(|_| {
                "corrupted v2 encrypted attachment payload (non-UTF-8 key id)".to_string()
            })?;
            validate_key_id(kid)?;
            let cipher = if kid == self.inner.active_kid {
                &self.inner.active_cipher
            } else {
                self.inner.keys.get(kid).ok_or_else(|| {
                    format!(
                        "unknown encryption key id '{kid}' for attachment; include it in DATA_ENCRYPTION_KEYS"
                    )
                })?
            };
            return cipher.decrypt_attachment_bytes_v2_in_place(
                kid,
                attachment_id,
                conversation_id,
                header_end,
                stored,
            );
        }
        if stored.starts_with(ENCRYPTED_ATTACHMENT_MAGIC) {
            let cipher = self.inner.keys.get(LEGACY_KEY_ID).ok_or_else(|| {
                format!(
                    "stored attachment uses legacy v1 encryption; include key id '{LEGACY_KEY_ID}' in DATA_ENCRYPTION_KEYS or set DATA_ENCRYPTION_KEY"
                )
            })?;
            return cipher.decrypt_attachment_bytes_in_place(
                attachment_id,
                conversation_id,
                stored,
            );
        }
        if stored.starts_with(ATTACHMENT_ENCRYPTED_NAMESPACE) {
            return Err("unrecognized reserved MENC header in attachment payload".into());
        }
        Ok(stored)
    }
}

/// Helper that decrypts a message body when a key ring is configured, unwraps `raw:v1:`
/// escaped plaintext bodies, or errors clearly if ciphertext is encountered without
/// `DATA_ENCRYPTION_KEYS` / `DATA_ENCRYPTION_KEY`.
pub fn decrypt_message_body_opt(
    key_ring: Option<&DataKeyRing>,
    message_id: Uuid,
    conversation_id: Uuid,
    stored: &str,
) -> Result<String, String> {
    if let Some(raw) = stored.strip_prefix(PLAINTEXT_BODY_ESCAPE_PREFIX) {
        return Ok(raw.to_string());
    }
    if let Some(ring) = key_ring {
        ring.decrypt_message_body(message_id, conversation_id, stored)
    } else if stored.starts_with(ENCRYPTED_BODY_PREFIX) || stored.starts_with(ENCRYPTED_BODY_V2_PREFIX)
    {
        Err("stored message is encrypted at rest; set DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEY".into())
    } else if stored.starts_with("enc:") || stored.starts_with("raw:") {
        Err("unrecognized reserved storage prefix in message body".into())
    } else {
        Ok(stored.to_string())
    }
}

/// Helper that decrypts attachment bytes when a key ring is configured, unwraps `MRAW\x01`
/// escaped plaintext attachments, or errors clearly if encrypted data is encountered without
/// `DATA_ENCRYPTION_KEYS` / `DATA_ENCRYPTION_KEY`.
pub fn decrypt_attachment_bytes_opt(
    key_ring: Option<&DataKeyRing>,
    attachment_id: Uuid,
    conversation_id: Uuid,
    stored: &[u8],
) -> Result<Vec<u8>, String> {
    decrypt_attachment_bytes_opt_owned(key_ring, attachment_id, conversation_id, stored.to_vec())
}

/// Owned-buffer variant of [`decrypt_attachment_bytes_opt`] that decrypts in place without
/// allocating a second multi-MiB buffer.
pub fn decrypt_attachment_bytes_opt_owned(
    key_ring: Option<&DataKeyRing>,
    attachment_id: Uuid,
    conversation_id: Uuid,
    mut stored: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if stored.starts_with(PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC) {
        stored.drain(..PLAINTEXT_ATTACHMENT_ESCAPE_MAGIC.len());
        return Ok(stored);
    }
    if stored.starts_with(ATTACHMENT_ESCAPE_NAMESPACE) {
        return Err("unrecognized reserved MRAW header in attachment payload".into());
    }
    if let Some(ring) = key_ring {
        ring.decrypt_attachment_bytes_in_place(attachment_id, conversation_id, stored)
    } else if stored.starts_with(ENCRYPTED_ATTACHMENT_MAGIC)
        || stored.starts_with(ENCRYPTED_ATTACHMENT_V2_MAGIC)
    {
        Err("stored attachment is encrypted at rest; set DATA_ENCRYPTION_KEYS or DATA_ENCRYPTION_KEY".into())
    } else if stored.starts_with(ATTACHMENT_ENCRYPTED_NAMESPACE) {
        Err("unrecognized reserved MENC header in attachment payload".into())
    } else {
        Ok(stored)
    }
}

/// Returns the `ring` crypto provider shared across `sqlx`, `reqwest`, and `tokio-tungstenite`.
#[allow(deprecated)]
pub fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ensures the default `rustls` ring crypto provider is installed once per process.
pub fn ensure_rustls_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Loads a PEM certificate chain and private key into a `rustls::ServerConfig` for TLS 1.3 / 1.2.
pub fn load_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, String> {
    ensure_rustls_provider();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("failed to read TLS certificate '{}': {e}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS certificate '{}': {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "TLS certificate file '{}' contains no certificates",
            cert_path.display()
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("failed to load TLS private key '{}': {e}", key_path.display()))?;

    let mut cfg = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS certificate/key pair: {e}"))?;
    // HTTP/1.1 is required for RFC 6455 WebSocket upgrades over TLS.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_password_hash_and_verify() {
        assert!(validate_password("short").is_err());
        assert!(validate_password("        ").is_err());
        assert!(validate_password("valid\0pass").is_err());
        assert!(validate_password(&"a".repeat(129)).is_err());

        let hash = hash_password("correct-horse-battery-staple").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct-horse-battery-staple", &hash));
        assert!(!verify_password("wrong-password-123", &hash));
        assert!(!verify_password("", &hash));
    }

    #[test]
    fn session_token_entropy_and_hashing() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_ne!(t1, t2);
        assert!(t1.len() >= 43);
        let h1 = hash_session_token(&t1);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, t1);
    }

    #[test]
    fn aes_256_gcm_message_and_attachment_roundtrip_and_aad_binding() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cipher = DataCipher::from_encoded(hex_key).unwrap();
        let other_cipher = DataCipher::from_bytes([0xAB; 32]);

        let msg_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let enc1 = cipher
            .encrypt_message_body(msg_id, conv_id, "secret hello 🔐")
            .unwrap();
        let enc2 = cipher
            .encrypt_message_body(msg_id, conv_id, "secret hello 🔐")
            .unwrap();
        assert!(enc1.starts_with(ENCRYPTED_BODY_PREFIX));
        assert_ne!(enc1, enc2, "random nonces must produce distinct ciphertexts");
        assert!(!enc1.contains("secret hello"));

        // Exact roundtrip
        assert_eq!(
            cipher.decrypt_message_body(msg_id, conv_id, &enc1).unwrap(),
            "secret hello 🔐"
        );
        // Wrong key rejected
        assert!(other_cipher.decrypt_message_body(msg_id, conv_id, &enc1).is_err());
        // Cross-message / cross-conversation AAD transplant rejected
        assert!(cipher.decrypt_message_body(Uuid::new_v4(), conv_id, &enc1).is_err());
        assert!(cipher.decrypt_message_body(msg_id, Uuid::new_v4(), &enc1).is_err());
        let ring = DataKeyRing::from_legacy_cipher(cipher.clone());
        // Missing cipher rejects encrypted body
        assert!(decrypt_message_body_opt(None, msg_id, conv_id, &enc1).is_err());
        // Legacy plaintext passes through cleanly
        assert_eq!(
            decrypt_message_body_opt(Some(&ring), msg_id, conv_id, "legacy text").unwrap(),
            "legacy text"
        );

        // Binary attachment roundtrip with all 256 byte values
        let att_id = Uuid::new_v4();
        let mut raw = b"\x89PNG\r\n\x1a\n".to_vec();
        raw.extend(0u8..=255);
        let enc_att = cipher.encrypt_attachment_bytes(att_id, conv_id, &raw).unwrap();
        assert!(enc_att.starts_with(ENCRYPTED_ATTACHMENT_MAGIC));
        assert!(!enc_att.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n"));
        assert_eq!(
            cipher.decrypt_attachment_bytes(att_id, conv_id, &enc_att).unwrap(),
            raw
        );
        // Tampered ciphertext rejected
        let mut tampered = enc_att.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher.decrypt_attachment_bytes(att_id, conv_id, &tampered).is_err());
        assert!(decrypt_attachment_bytes_opt(None, att_id, conv_id, &enc_att).is_err());
    }

    #[test]
    fn plaintext_body_escaping_prevents_enc_prefix_poisoning() {
        let ring = DataKeyRing::from_legacy_cipher(DataCipher::from_bytes([0x42; 32]));
        let msg_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();

        for body in [
            "enc:v1:not-valid-base64!!!",
            "enc:v2:k9:not-valid-base64!!!",
            "enc:v3:future-format",
            "enc:arbitrary-prefix",
            "raw:v1:literal-user-text",
            "raw:v2:future-escape",
            "raw:v1:enc:v1:nested",
            "raw:v1:enc:v2:k1:nested",
            "ordinary message",
        ] {
            let stored = encode_plaintext_body_for_storage(body);
            if body.starts_with(ENCRYPTED_BODY_NAMESPACE_PREFIX)
                || body.starts_with(RAW_BODY_NAMESPACE_PREFIX)
            {
                assert!(stored.starts_with(PLAINTEXT_BODY_ESCAPE_PREFIX));
            } else {
                assert_eq!(stored, body);
            }
            // Readable both without a key ring and after enabling at-rest encryption later.
            assert_eq!(
                decrypt_message_body_opt(None, msg_id, conv_id, &stored).unwrap(),
                body
            );
            assert_eq!(
                decrypt_message_body_opt(Some(&ring), msg_id, conv_id, &stored).unwrap(),
                body
            );
        }
    }

    #[test]
    fn key_ring_parsing_validation_and_redacted_debug() {
        let k1_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let k2_b64 = BASE64_STD.encode([0x22u8; 32]);
        let spec = format!("k2_2026:{k2_b64}, v1:{k1_hex}");
        let ring = DataKeyRing::from_env_spec(&spec).unwrap();
        assert_eq!(ring.active_kid(), "k2_2026");
        assert_eq!(ring.key_ids(), vec!["k2_2026", "v1"]);
        assert!(ring.contains_key_id("k2_2026"));
        assert!(ring.contains_key_id("v1"));
        assert!(!ring.contains_key_id("k3"));

        // Debug output exposes key IDs but never leaks key bytes or encoded keys.
        let dbg = format!("{ring:?}");
        assert!(dbg.contains("k2_2026"));
        assert!(!dbg.contains(k1_hex));
        assert!(!dbg.contains(&k2_b64));

        // Validation failures must never echo key material or malformed kid fragments.
        assert!(DataKeyRing::from_env_spec("").is_err());
        assert!(DataKeyRing::from_env_spec("k1:short,").is_err());
        assert!(DataKeyRing::from_env_spec("missing_colon").is_err());
        let bad_kid_secret = "secret!frag";
        let kid_err = DataKeyRing::from_env_spec(&format!("{bad_kid_secret}:{k1_hex}")).unwrap_err();
        assert!(!kid_err.contains(bad_kid_secret));
        assert!(kid_err.contains("position 1"));
        assert!(DataKeyRing::from_env_spec(&format!("k1:{k1_hex},k1:{k1_hex}")).is_err());
        let bad_secret = "super-secret-invalid-key-material";
        let err = DataKeyRing::from_env_spec(&format!("k1:{bad_secret}")).unwrap_err();
        assert!(!err.contains(bad_secret));
        assert!(err.contains("k1"));
        assert!(validate_key_id(&"a".repeat(MAX_KEY_ID_LEN + 1)).is_err());
        assert!(validate_key_id("k1:evil").is_err());
    }

    #[test]
    fn key_ring_v2_roundtrip_legacy_reads_and_aad_kid_tampering_rejected() {
        let legacy_cipher = DataCipher::from_bytes([0x11; 32]);
        let new_cipher = DataCipher::from_bytes([0x22; 32]);

        let ring = DataKeyRing::from_entries(vec![
            ("k2".into(), new_cipher.clone()),
            ("v1".into(), legacy_cipher.clone()),
        ])
        .unwrap();
        let ring_k2_only = DataKeyRing::from_entries(vec![("k2".into(), new_cipher)]).unwrap();
        // Same key bytes registered under two different kid labels to prove kid is bound in AAD!
        let same_bytes_ring = DataKeyRing::from_entries(vec![
            ("k2".into(), DataCipher::from_bytes([0x22; 32])),
            ("k2_alias".into(), DataCipher::from_bytes([0x22; 32])),
        ])
        .unwrap();

        let msg_id = Uuid::new_v4();
        let att_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();

        // 1. Legacy v1 rows decrypt through the multi-key ring, and fail cleanly after dropping v1.
        let legacy_msg = legacy_cipher
            .encrypt_message_body(msg_id, conv_id, "legacy v1 message")
            .unwrap();
        assert!(!ring.is_message_on_active_key(&legacy_msg));
        assert_eq!(
            ring.decrypt_message_body(msg_id, conv_id, &legacy_msg)
                .unwrap(),
            "legacy v1 message"
        );
        assert!(ring_k2_only.decrypt_message_body(msg_id, conv_id, &legacy_msg).is_err());

        let raw_att = b"\x89PNG\r\n\x1a\nlegacy-image-bytes".to_vec();
        let legacy_att = legacy_cipher
            .encrypt_attachment_bytes(att_id, conv_id, &raw_att)
            .unwrap();
        assert!(!ring.is_attachment_on_active_key(&legacy_att));
        assert_eq!(
            ring.decrypt_attachment_bytes(att_id, conv_id, &legacy_att)
                .unwrap(),
            raw_att
        );
        assert!(ring_k2_only.decrypt_attachment_bytes(att_id, conv_id, &legacy_att).is_err());

        // 2. New writes use enc:v2:k2: and MENC\x02\x02k2.
        let v2_msg = ring
            .encrypt_message_body(msg_id, conv_id, "rotated v2 message 🔐")
            .unwrap();
        assert!(v2_msg.starts_with("enc:v2:k2:"));
        assert!(ring.is_message_on_active_key(&v2_msg));
        assert_eq!(
            ring.decrypt_message_body(msg_id, conv_id, &v2_msg).unwrap(),
            "rotated v2 message 🔐"
        );
        assert!(decrypt_message_body_opt(None, msg_id, conv_id, &v2_msg).is_err());

        let v2_att = ring
            .encrypt_attachment_bytes(att_id, conv_id, &raw_att)
            .unwrap();
        assert!(v2_att.starts_with(b"MENC\x02\x02k2"));
        assert!(ring.is_attachment_on_active_key(&v2_att));
        assert_eq!(
            ring.decrypt_attachment_bytes(att_id, conv_id, &v2_att)
                .unwrap(),
            raw_att
        );
        assert!(decrypt_attachment_bytes_opt(None, att_id, conv_id, &v2_att).is_err());

        // 3. Swapping kid header while keeping identical key material MUST fail AAD authentication!
        let b64_payload = v2_msg.strip_prefix("enc:v2:k2:").unwrap();
        let tampered_msg_kid = format!("enc:v2:k2_alias:{b64_payload}");
        assert!(
            same_bytes_ring
                .decrypt_message_body(msg_id, conv_id, &tampered_msg_kid)
                .is_err(),
            "kid tampering in message prefix must fail AAD check even with identical key bytes"
        );

        let att_payload = &v2_att[5 + 1 + 2..]; // after MENC\x02 + len(2) + "k2"
        let mut tampered_att_kid = Vec::new();
        tampered_att_kid.extend_from_slice(ENCRYPTED_ATTACHMENT_V2_MAGIC);
        tampered_att_kid.push(b"k2_alias".len() as u8);
        tampered_att_kid.extend_from_slice(b"k2_alias");
        tampered_att_kid.extend_from_slice(att_payload);
        assert!(
            same_bytes_ring
                .decrypt_attachment_bytes(att_id, conv_id, &tampered_att_kid)
                .is_err(),
            "kid tampering in attachment header must fail AAD check even with identical key bytes"
        );

        // 4. Malformed v2 headers fail cleanly without panicking, and legacy DataCipher fails closed on v2.
        assert!(ring.decrypt_message_body(msg_id, conv_id, "enc:v2:nocolon").is_err());
        assert!(ring.decrypt_attachment_bytes(att_id, conv_id, b"MENC\x02").is_err());
        assert!(ring.decrypt_attachment_bytes(att_id, conv_id, b"MENC\x02\x00").is_err());
        assert!(ring.decrypt_attachment_bytes(att_id, conv_id, b"MENC\x02\x10short").is_err());
        assert!(
            legacy_cipher
                .decrypt_message_body(msg_id, conv_id, &v2_msg)
                .is_err(),
            "DataCipher::decrypt_message_body must fail closed on enc:v2: ciphertexts"
        );
        assert!(
            legacy_cipher
                .decrypt_attachment_bytes(att_id, conv_id, &v2_att)
                .is_err(),
            "DataCipher::decrypt_attachment_bytes must fail closed on MENC\\x02 ciphertexts"
        );
    }

    #[test]
    fn verify_password_rejects_downgraded_or_excessive_phc_parameters() {
        // Non-Argon2id algorithm rejected
        assert!(!verify_password(
            "password123",
            "$argon2i$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"
        ));
        // Weak m_cost (< 8192 KiB) rejected
        assert!(!verify_password(
            "password123",
            "$argon2id$v=19$m=8,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"
        ));
        // Excessive m_cost (> 65536 KiB) rejected before Argon2 allocates memory
        assert!(!verify_password(
            "password123",
            "$argon2id$v=19$m=4000000,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"
        ));
        // Excessive t_cost rejected
        assert!(!verify_password(
            "password123",
            "$argon2id$v=19$m=19456,t=100,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"
        ));
        // Short salt (< 16 bytes; 8 bytes -> 11 b64 chars) rejected
        assert!(!verify_password(
            "password123",
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        // Truncated output hash (!= 32 bytes; 16 bytes -> 22 b64 chars) rejected
        assert!(!verify_password(
            "password123",
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"
        ));
    }

    #[test]
    fn unrecognized_prefix_versions_fail_closed() {
        let msg_id = Uuid::new_v4();
        let att_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();
        let cipher = DataCipher::from_bytes([0x42; 32]);
        let ring = DataKeyRing::from_entries(vec![("k1".into(), cipher.clone())]).unwrap();

        for bad_msg in ["enc:v3:k1:AAAA", "enc:future", "raw:v2:hello", "raw:"] {
            assert!(
                cipher.decrypt_message_body(msg_id, conv_id, bad_msg).is_err(),
                "DataCipher must fail closed on {bad_msg:?}"
            );
            assert!(
                ring.decrypt_message_body(msg_id, conv_id, bad_msg).is_err(),
                "DataKeyRing must fail closed on {bad_msg:?}"
            );
            assert!(
                decrypt_message_body_opt(None, msg_id, conv_id, bad_msg).is_err(),
                "decrypt_message_body_opt(None) must fail closed on {bad_msg:?}"
            );
        }

        for bad_att in [
            b"MENC\x03payload".as_slice(),
            b"MENC",
            b"MENC\xFF",
            b"MRAW\x02payload",
            b"MRAW",
        ] {
            assert!(
                cipher
                    .decrypt_attachment_bytes(att_id, conv_id, bad_att)
                    .is_err(),
                "DataCipher must fail closed on {bad_att:?}"
            );
            assert!(
                ring.decrypt_attachment_bytes(att_id, conv_id, bad_att)
                    .is_err(),
                "DataKeyRing must fail closed on {bad_att:?}"
            );
            assert!(
                decrypt_attachment_bytes_opt(None, att_id, conv_id, bad_att).is_err(),
                "decrypt_attachment_bytes_opt(None) must fail closed on {bad_att:?}"
            );
        }

        // MRAW\x01 escaping preserves raw opaque blobs starting with MENC or MRAW (PR33-H1).
        for raw_blob in [
            b"MENC\x01fake-e2ee-blob-payload".as_slice(),
            b"MENC\x02\x02k1fake-e2ee-blob",
            b"MRAW\x01already-starts-with-mraw",
            b"normal-binary-blob",
        ] {
            let escaped = escape_plaintext_attachment_bytes(raw_blob);
            assert_eq!(
                decrypt_attachment_bytes_opt(None, att_id, conv_id, &escaped).unwrap(),
                raw_blob
            );
            assert_eq!(
                ring.decrypt_attachment_bytes(att_id, conv_id, &escaped)
                    .unwrap(),
                raw_blob
            );
            assert_eq!(
                cipher
                    .decrypt_attachment_bytes(att_id, conv_id, &escaped)
                    .unwrap(),
                raw_blob
            );
        }
    }
}
