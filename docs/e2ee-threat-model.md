# Messenger End-to-End Encryption (E2EE) Threat Model & Non-Goals

## Security Goals

- **Message & Attachment Confidentiality**: Every `application/x-e2ee-v1` message body and encrypted attachment blob (`/blobs`) is encrypted on the sender's device with AES-256-GCM before leaving the client. The server only stores opaque ciphertexts (`application/octet-stream` / `encrypted.bin` for blobs) and never possesses conversation epoch keys, per-file keys, or Recovery Keys.
- **Cross-Signed Device Integrity**: Each user publishes a long-lived Root Identity public key (`ECDSA P-256`) and cross-signs each registered device's signing and ECDH public keys (`messenger:device:v1:...`). Clients reject any server-returned device lacking a valid `root_signature` under the user's pinned Root Identity key.
- **Anti-MitM & Anti-Downgrade Controls**:
  - **Day-0 QR Pinning & Safety Numbers**: Users can pin a contact's Root Identity out-of-band before contacting the server (`messenger:id:v1:<user_id>:<pub>`), or verify a 60-digit Safety Number afterward.
  - **Hard Alarms**: Once a contact is pinned (TOFU or Verified), any server identity key change, QR mismatch (persisted in IndexedDB + Recovery Key backup), or key removal triggers a hard block (`key_changed` / `downgrade_blocked`) until explicitly resolved out-of-band.
  - **No Silent Downgrade**: Once a conversation reaches `current_e2ee_epoch > 0`, both the server (`409 e2ee_required`) and the web client block plaintext messages and plaintext raster image uploads.
  - **Strict Verified-Only Mode**: Optional global or per-conversation setting blocking sends unless every participant is Verified ✓.
- **Membership-Bound Forward & Post-Compromise Security**:
  - Removing a group member purges their envelopes on the server and rotates to a new epoch key. Clients leave coverage unknown on synced epochs so each client rotates once to its own verified member set on first send.
  - Periodic rotation occurs automatically every 500 messages or 7 days, or whenever a member's active device set changes.
  - Historical epoch backfill is only initiated when the user explicitly adds a member to a `share_history_with_new_members = true` group, and both sender and target `min_e2ee_epoch` are enforced server-side.
- **Account-Recovery Custody**: Users receive a 256-bit Crockford Base32 Recovery Key displayed once; the server stores only an AES-256-GCM encrypted backup blob protected by optimistic locking (`expected_version`). Identity resets (`PUT /api/v1/e2ee/identity { reset: true }`) and backup deletions (`DELETE /api/v1/e2ee/backup`) require current-password re-authentication.

## Trust Boundaries & Known Limitations (Non-Goals)

- **Compromised Web Origin / Active XSS**: Browser E2EE executes in the same JavaScript origin as the SPA. While private keys are stored as non-extractable WebCrypto `CryptoKey` handles in IndexedDB, an attacker who achieves arbitrary JavaScript execution on the origin (e.g., via a compromised static asset server or XSS) can invoke `crypto.subtle` while the tab is open or exfiltrate decrypted plaintext from the DOM. Mitigation relies on strict server-delivered CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `HttpOnly; SameSite=Strict` sessions, React auto-escaping, and TLS/WireGuard transport security. For high-assurance environments where the static-asset server is untrusted, use the native client rather than a server-served web SPA.
- **Metadata Visibility**: The server still observes social-graph and transport metadata — conversation membership, message timestamps, sequence numbers, ciphertext sizes, sender/recipient IDs, online presence, and read cursors. Traffic-analysis resistance and sealed-sender metadata hiding are out of scope.
- **Per-Message Ratcheting (Double Ratchet / MLS)**: Messenger uses epoch-based symmetric AES-256-GCM keys rotated on membership/device changes, every 500 messages, or every 7 days rather than per-message Double Ratchet or MLS tree ratchets. Compromise of a single epoch key exposes messages sent within that epoch window until the next rotation.
- **Endpoint Compromise**: If a user's physical device, OS user account, or Recovery Key is compromised, the attacker can read messages accessible to that device or Recovery Key until the device is revoked or the identity is reset.
