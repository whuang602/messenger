use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use rand::RngCore;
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
/// 5-byte magic header marking an AES-256-GCM encrypted attachment payload.
/// Chosen so it never collides with PNG, JPEG, GIF, or WebP magic headers.
pub const ENCRYPTED_ATTACHMENT_MAGIC: &[u8; 5] = b"MENC\x01";
const AES_GCM_NONCE_LEN: usize = 12;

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

/// Hashes a password with Argon2id and a fresh 128-bit cryptographic salt.
///
/// Call this inside `tokio::task::spawn_blocking` from async handlers.
pub fn hash_password(password: &str) -> Result<String, String> {
    validate_password(password)?;
    let salt = SaltString::generate(&mut ArgonOsRng);
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("password hashing failed: {e}"))
}

/// Verifies `password` against an Argon2id PHC hash string in constant time.
///
/// Call this inside `tokio::task::spawn_blocking` from async handlers.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    if password.len() > MAX_PASSWORD_LEN || password.is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Runs a dummy Argon2id verification so login latency is uniform even when the
/// requested username does not exist (mitigates timing-based user enumeration).
pub fn dummy_verify_password(password: &str) {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY_HASH.get_or_init(|| {
        hash_password("messenger-dummy-timing-shield").expect("hash dummy password")
    });
    let _ = verify_password(password, dummy);
}

/// Generates a 256-bit cryptographically random URL-safe bearer session token.
pub fn generate_session_token() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    BASE64_URL.encode(raw)
}

/// Hashes a raw bearer session token with SHA-256 for storage at rest in PostgreSQL
/// and `db-engine` so a raw database dump cannot hijack active sessions.
pub fn hash_session_token(raw_token: &str) -> String {
    sha256_hex(raw_token.as_bytes())
}

/// Symmetric AES-256-GCM cipher for encrypting message bodies and image attachments at rest.
#[derive(Clone)]
pub struct DataCipher {
    key: Arc<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for DataCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataCipher([REDACTED])")
    }
}

impl DataCipher {
    /// Constructs a `DataCipher` from a 32-byte key.
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self {
            key: Arc::new(Zeroizing::new(key)),
        }
    }

    /// Parses a 32-byte key from either 64 hexadecimal characters or standard/URL-safe base64.
    pub fn from_encoded(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut key = [0u8; 32];
            for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let s = std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8 in hex key")?;
                key[idx] = u8::from_str_radix(s, 16)
                    .map_err(|_| "DATA_ENCRYPTION_KEY contains invalid hex")?;
            }
            return Ok(Self::from_bytes(key));
        }
        let decoded = BASE64_STD
            .decode(trimmed)
            .or_else(|_| BASE64_URL.decode(trimmed))
            .map_err(|_| {
                "DATA_ENCRYPTION_KEY must be a 32-byte key encoded as 64 hex chars or base64"
                    .to_string()
            })?;
        let key: [u8; 32] = decoded.try_into().map_err(|_| {
            "DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)".to_string()
        })?;
        Ok(Self::from_bytes(key))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key[..]).expect("32-byte AES-256 key")
    }

    /// Encrypts a message body using AES-256-GCM with AAD bound to `(message_id, conversation_id)`.
    pub fn encrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        plaintext: &str,
    ) -> Result<String, String> {
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let aad = format!("msg:v1:{message_id}:{conversation_id}");
        let ciphertext = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed for message body".to_string())?;
        let mut combined = Vec::with_capacity(AES_GCM_NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{ENCRYPTED_BODY_PREFIX}{}",
            BASE64_STD.encode(combined)
        ))
    }

    /// Decrypts a stored message body. Legacy unencrypted strings without `enc:v1:` pass through.
    pub fn decrypt_message_body(
        &self,
        message_id: Uuid,
        conversation_id: Uuid,
        stored: &str,
    ) -> Result<String, String> {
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
        let aad = format!("msg:v1:{message_id}:{conversation_id}");
        let plaintext = self
            .cipher()
            .decrypt(
                Nonce::from_slice(nonce_bytes),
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
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let aad = format!("att:v1:{attachment_id}:{conversation_id}");
        let ciphertext = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: raw,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed for attachment".to_string())?;
        let mut out =
            Vec::with_capacity(ENCRYPTED_ATTACHMENT_MAGIC.len() + AES_GCM_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(ENCRYPTED_ATTACHMENT_MAGIC);
        out.extend_from_slice(&nonce_bytes);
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
        let aad = format!("att:v1:{attachment_id}:{conversation_id}");
        self.cipher()
            .decrypt(
                Nonce::from_slice(nonce_bytes),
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

/// Helper that decrypts a message body when a cipher is configured, or errors clearly if
/// encrypted data is encountered without `DATA_ENCRYPTION_KEY`.
pub fn decrypt_message_body_opt(
    cipher: Option<&DataCipher>,
    message_id: Uuid,
    conversation_id: Uuid,
    stored: &str,
) -> Result<String, String> {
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
}
