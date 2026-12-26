-- Add Argon2id password hash storage for accounts and session expiration TTLs.
-- Existing legacy accounts (password_hash IS NULL) cannot sign in until provisioned.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_hash TEXT;

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

-- Purge legacy unhashed sessions issued before password authentication was enabled.
DELETE FROM sessions;
