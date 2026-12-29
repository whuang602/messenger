-- Phase 2: Session inventory, client labels, sliding idle expiry, and per-session revocation.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS id UUID,
    ADD COLUMN IF NOT EXISTS user_agent TEXT,
    ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

UPDATE sessions
SET id = gen_random_uuid()
WHERE id IS NULL;

UPDATE sessions
SET last_seen_at = created_at
WHERE last_seen_at IS NULL;

ALTER TABLE sessions
    ALTER COLUMN id SET NOT NULL,
    ALTER COLUMN last_seen_at SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_id ON sessions (id);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id_created_at
    ON sessions (user_id, created_at DESC, id DESC);
