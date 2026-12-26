-- Add Argon2id password hashes to users for real authentication.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_hash TEXT;
