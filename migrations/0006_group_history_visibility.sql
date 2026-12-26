-- Per-group pre-join history visibility toggle and per-member visibility cutoff.
-- Groups default to hiding prior history from newly added members
-- (`share_history_with_new_members = FALSE`); existing members and founders
-- start with `visible_from_seq = 0`.

ALTER TABLE conversations
    ADD COLUMN IF NOT EXISTS share_history_with_new_members BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE conversation_members
    ADD COLUMN IF NOT EXISTS visible_from_seq BIGINT NOT NULL DEFAULT 0
    CHECK (visible_from_seq >= 0);

CREATE INDEX IF NOT EXISTS idx_messages_conv_attachment_seq
    ON messages (conversation_id, attachment_id, seq DESC)
    WHERE attachment_id IS NOT NULL;
