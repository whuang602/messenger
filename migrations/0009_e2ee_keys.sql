-- Phase 3B: End-to-End Encryption (E2EE) key directory, device cross-signing,
-- per-epoch conversation key envelopes, and encrypted Recovery Key backups.

ALTER TABLE conversations
    ADD COLUMN IF NOT EXISTS current_e2ee_epoch INT NOT NULL DEFAULT 0
    CHECK (current_e2ee_epoch >= 0);

ALTER TABLE conversation_members
    ADD COLUMN IF NOT EXISTS min_e2ee_epoch INT NOT NULL DEFAULT 1
    CHECK (min_e2ee_epoch >= 1);

CREATE TABLE IF NOT EXISTS user_identities (
    user_id      UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    identity_pub TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS user_devices (
    device_id      UUID PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label          TEXT NOT NULL,
    sign_pub       TEXT NOT NULL,
    dh_pub         TEXT NOT NULL,
    root_signature TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_user_devices_user_created
    ON user_devices (user_id, created_at ASC, device_id ASC);

CREATE TABLE IF NOT EXISTS conversation_key_envelopes (
    conversation_id  UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    epoch            INT NOT NULL CHECK (epoch > 0),
    target_device_id UUID NOT NULL REFERENCES user_devices(device_id) ON DELETE CASCADE,
    sender_device_id UUID NOT NULL REFERENCES user_devices(device_id) ON DELETE RESTRICT,
    ephemeral_pub    TEXT NOT NULL,
    wrapped_key      TEXT NOT NULL,
    signature        TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (conversation_id, epoch, target_device_id)
);

CREATE INDEX IF NOT EXISTS idx_conv_key_envelopes_target
    ON conversation_key_envelopes (conversation_id, target_device_id, epoch ASC);

CREATE INDEX IF NOT EXISTS idx_conv_key_envelopes_target_dev
    ON conversation_key_envelopes (target_device_id);

CREATE INDEX IF NOT EXISTS idx_conv_key_envelopes_sender_dev
    ON conversation_key_envelopes (sender_device_id);

CREATE TABLE IF NOT EXISTS user_key_backups (
    user_id    UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version    BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    nonce      TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
