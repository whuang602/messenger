-- Group chat support: optional group name & owner (creator_id) on conversations,
-- plus per-member role on conversation_members.
-- Direct (1-1) conversations keep name and creator_id NULL; group conversations set both.

ALTER TABLE conversations
    ADD COLUMN IF NOT EXISTS name TEXT;

ALTER TABLE conversations
    ADD COLUMN IF NOT EXISTS creator_id UUID REFERENCES users(id);

ALTER TABLE conversation_members
    ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'member'
    CHECK (role IN ('owner', 'admin', 'member'));
