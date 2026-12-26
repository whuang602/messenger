-- Add Argon2id password hash storage for accounts and session expiration TTLs.
-- Existing legacy accounts (password_hash IS NULL) cannot sign in until provisioned.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_hash TEXT;

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

-- Escape pre-upgrade plaintext message bodies that collide with the storage
-- encryption/escaping prefixes (`enc:v1:` / `raw:v1:`).
UPDATE messages
   SET body = 'raw:v1:' || body
 WHERE body LIKE 'enc:v1:%' OR body LIKE 'raw:v1:%';

-- Purge legacy unhashed sessions issued before password authentication was enabled.
DELETE FROM sessions;

ALTER TABLE sessions
    ALTER COLUMN expires_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
    ON sessions (expires_at);
