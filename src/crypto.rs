use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::models::sha256_hex;

/// Minimum accepted password length in bytes.
pub const MIN_PASSWORD_LEN: usize = 8;
/// Maximum accepted password length in bytes (prevents DoS on password hashing).
pub const MAX_PASSWORD_LEN: usize = 128;

/// Prefix marking an AES-256-GCM encrypted message body stored in PostgreSQL and `db-engine`.
pub const ENCRYPTED_BODY_PREFIX: &str = "enc:v1:";
/// Prefix escaping literal plaintext bodies that start with `enc:v1:` or `raw:v1:` when
/// encryption at rest is disabled, preventing prefix-injection read errors.
pub const PLAINTEXT_BODY_ESCAPE_PREFIX: &str = "raw:v1:";
/// 5-byte magic header marking an AES-256-GCM encrypted attachment payload.
/// Chosen so it never collides with PNG, JPEG, GIF, or WebP magic headers.
pub const ENCRYPTED_ATTACHMENT_MAGIC: &[u8; 5] = b"MENC\x01";
const AES_GCM_NONCE_LEN: usize = 12;

/// Escapes plaintext message bodies before storing them unencrypted so user-supplied text
/// beginning with `enc:v1:` or `raw:v1:` can never be confused with ciphertext.
pub fn encode_plaintext_body_for_storage(plaintext: &str) -> String {
    if plaintext.starts_with(ENCRYPTED_BODY_PREFIX)
        || plaintext.starts_with(PLAINTEXT_BODY_ESCAPE_PREFIX)
    {
        format!("{PLAINTEXT_BODY_ESCAPE_PREFIX}{plaintext}")
    } else {
        plaintext.to_string()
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
        let aad = format!("msg:v1:{message_id}:{conversation_id}");
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed for message body".to_string())?;
        let mut combined = Vec::with_capacity(AES_GCM_NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{ENCRYPTED_BODY_PREFIX}{}",
            BASE64_STD.encode(combined)
        ))
    }

    /// Decrypts a stored message body. Escaped `raw:v1:` and legacy unencrypted strings pass through.
    pub fn decrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        stored: &str,
    ) -> Result<String, String> {
        if let Some(raw) = stored.strip_prefix(PLAINTEXT_BODY_ESCAPE_PREFIX) {
            return Ok(raw.to_string());
        }
        let Some(encoded) = stored.strip_prefix(ENCRYPTED_BODY_PREFIX) else {
            return Ok(stored.to_string());
        };
        let combined = BASE64_STD
            .decode(encoded)
            .map_err(|_| "corrupted encrypted message body (invalid base64)".to_string())?;
        if combined.len() < AES_GCM_NONCE_LEN + 16 {
            return Err("corrupted encrypted message body (truncated)".into());
        }
        let (nonce_bytes, ciphertext) = combined.split_at(AES_GCM_NONCE_LEN);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| "corrupted encrypted message body (invalid nonce)".to_string())?;
        let aad = format!("msg:v1:{message_id}:{conversation_id}");
        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                "failed to decrypt message body (wrong DATA_ENCRYPTION_KEY or tampered data)"
                    .to_string()
            })?;
        String::from_utf8(plaintext)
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
        let aad = format!("att:v1:{attachment_id}:{conversation_id}");
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: raw,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed for attachment".to_string())?;
        let mut out = Vec::with_capacity(
            ENCRYPTED_ATTACHMENT_MAGIC.len() + AES_GCM_NONCE_LEN + ciphertext.len(),
        );
        out.extend_from_slice(ENCRYPTED_ATTACHMENT_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts stored attachment bytes. Legacy unencrypted image payloads pass through unchanged.
    pub fn decrypt_attachment_bytes(
        &self,
        attachment_id: Uuid,
        conversation_id: Uuid,
        stored: &[u8],
    ) -> Result<Vec<u8>, String> {
        let Some(rest) = stored.strip_prefix(ENCRYPTED_ATTACHMENT_MAGIC) else {
            return Ok(stored.to_vec());
        };
        if rest.len() < AES_GCM_NONCE_LEN + 16 {
            return Err("corrupted encrypted attachment payload (truncated)".into());
        }
        let (nonce_bytes, ciphertext) = rest.split_at(AES_GCM_NONCE_LEN);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| "corrupted encrypted attachment payload (invalid nonce)".to_string())?;
        let aad = format!("att:v1:{attachment_id}:{conversation_id}");
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                "failed to decrypt attachment (wrong DATA_ENCRYPTION_KEY or tampered data)"
                    .to_string()
            })
    }
}

/// Helper that decrypts a message body when a cipher is configured, unwraps `raw:v1:`
/// escaped plaintext bodies, or errors clearly if ciphertext is encountered without
/// `DATA_ENCRYPTION_KEY`.
pub fn decrypt_message_body_opt(
    cipher: Option<&DataCipher>,
    message_id: Uuid,
    conversation_id: Uuid,
    stored: &str,
) -> Result<String, String> {
    if let Some(raw) = stored.strip_prefix(PLAINTEXT_BODY_ESCAPE_PREFIX) {
        return Ok(raw.to_string());
    }
    if let Some(c) = cipher {
        c.decrypt_message_body(message_id, conversation_id, stored)
    } else if stored.starts_with(ENCRYPTED_BODY_PREFIX) {
        Err("stored message is encrypted at rest; set DATA_ENCRYPTION_KEY".into())
    } else {
        Ok(stored.to_string())
    }
}

/// Helper that decrypts attachment bytes when a cipher is configured, or errors clearly if
/// encrypted data is encountered without `DATA_ENCRYPTION_KEY`.
pub fn decrypt_attachment_bytes_opt(
    cipher: Option<&DataCipher>,
    attachment_id: Uuid,
    conversation_id: Uuid,
    stored: &[u8],
) -> Result<Vec<u8>, String> {
    if let Some(c) = cipher {
        c.decrypt_attachment_bytes(attachment_id, conversation_id, stored)
    } else if stored.starts_with(ENCRYPTED_ATTACHMENT_MAGIC) {
        Err("stored attachment is encrypted at rest; set DATA_ENCRYPTION_KEY".into())
    } else {
        Ok(stored.to_vec())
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

/// Loads one or more PEM CA certificates for verifying custom/private server certificates.
pub fn load_ca_certs(ca_path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
        .map_err(|e| format!("failed to read CA cert '{}': {e}", ca_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA cert '{}': {e}", ca_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "CA cert file '{}' contains no certificates",
            ca_path.display()
        ));
    }
    Ok(certs)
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
        // Missing cipher rejects encrypted body
        assert!(decrypt_message_body_opt(None, msg_id, conv_id, &enc1).is_err());
        // Legacy plaintext passes through cleanly
        assert_eq!(
            decrypt_message_body_opt(Some(&cipher), msg_id, conv_id, "legacy text").unwrap(),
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
        let cipher = DataCipher::from_bytes([0x42; 32]);
        let msg_id = Uuid::new_v4();
        let conv_id = Uuid::new_v4();

        for body in [
            "enc:v1:not-valid-base64!!!",
            "raw:v1:literal-user-text",
            "raw:v1:enc:v1:nested",
            "ordinary message",
        ] {
            let stored = encode_plaintext_body_for_storage(body);
            if body.starts_with(ENCRYPTED_BODY_PREFIX)
                || body.starts_with(PLAINTEXT_BODY_ESCAPE_PREFIX)
            {
                assert!(stored.starts_with(PLAINTEXT_BODY_ESCAPE_PREFIX));
            } else {
                assert_eq!(stored, body);
            }
            // Readable both without a cipher and after enabling at-rest encryption later.
            assert_eq!(
                decrypt_message_body_opt(None, msg_id, conv_id, &stored).unwrap(),
                body
            );
            assert_eq!(
                decrypt_message_body_opt(Some(&cipher), msg_id, conv_id, &stored).unwrap(),
                body
            );
        }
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
}
