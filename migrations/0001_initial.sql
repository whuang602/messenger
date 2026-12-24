-- Initial schema for messenger-server (Milestone 1: 1-1 messaging, future-ready for group chats & E2EE).

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS conversations (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('direct', 'group')),
    direct_key TEXT UNIQUE,
    last_seq BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    -- Direct (1-1) conversations are always keyed by their canonical member pair;
    -- group conversations never carry a direct_key.
    CONSTRAINT conversations_kind_direct_key_check CHECK (
        (kind = 'direct' AND direct_key IS NOT NULL)
        OR (kind = 'group' AND direct_key IS NULL)
    )
);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (conversation_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_conversation_members_user_id
    ON conversation_members(user_id);

CREATE TABLE IF NOT EXISTS messages (
    id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq BIGINT NOT NULL,
    sender_id UUID NOT NULL REFERENCES users(id),
    recipient_id UUID REFERENCES users(id),
    content_type TEXT NOT NULL DEFAULT 'text/plain',
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ,
    UNIQUE (conversation_id, seq)
);

-- NOTE: no separate (conversation_id, seq) index is needed; the UNIQUE constraint
-- above already creates a btree index that serves history/pagination queries.

CREATE INDEX IF NOT EXISTS idx_messages_undelivered
    ON messages(recipient_id, created_at, seq)
    WHERE delivered_at IS NULL;
