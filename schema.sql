CREATE TABLE IF NOT EXISTS users (
 id UUID PRIMARY KEY, number TEXT NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE,
 display_name TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS contacts (
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE, contact_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 nickname TEXT NOT NULL DEFAULT '', PRIMARY KEY(owner_id,contact_id), CHECK(owner_id <> contact_id)
);
CREATE TABLE IF NOT EXISTS conversations (
 id UUID PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('direct','group')), name TEXT NOT NULL DEFAULT '',
 direct_key TEXT UNIQUE, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS members (
 conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE, user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 PRIMARY KEY(conversation_id,user_id)
);
CREATE TABLE IF NOT EXISTS messages (
 id UUID PRIMARY KEY, conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 sender_id UUID NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), deleted_at TIMESTAMPTZ,
 CHECK(length(body) <= 10000)
);
CREATE INDEX IF NOT EXISTS messages_history ON messages(conversation_id,created_at,id);
CREATE INDEX IF NOT EXISTS members_user ON members(user_id);
