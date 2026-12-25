-- Server-persisted per-member read cursors so unread counts stay synchronized
-- across desktop web, mobile web, and CLI sessions.

ALTER TABLE conversation_members
    ADD COLUMN IF NOT EXISTS last_read_seq BIGINT NOT NULL DEFAULT 0
    CHECK (last_read_seq >= 0);

CREATE INDEX IF NOT EXISTS idx_messages_conv_seq_sender
    ON messages (conversation_id, seq) INCLUDE (sender_id);
