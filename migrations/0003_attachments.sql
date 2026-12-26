-- Binary image attachments stored losslessly (raw BYTEA + SHA-256) and linked
-- from messages for byte-for-byte verified image transfer across Postgres and db-engine.

CREATE TABLE IF NOT EXISTS attachments (
    id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    uploader_id UUID NOT NULL REFERENCES users(id),
    content_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    byte_size BIGINT NOT NULL CHECK (byte_size > 0),
    sha256 TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_conversation_id
    ON attachments(conversation_id, created_at);

ALTER TABLE messages
    ADD COLUMN IF NOT EXISTS attachment_id UUID REFERENCES attachments(id);
