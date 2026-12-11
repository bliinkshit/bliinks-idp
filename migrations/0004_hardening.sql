CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_key
    ON users (lower(username));

ALTER TABLE oauth_authorization_codes
    ADD COLUMN IF NOT EXISTS code_challenge TEXT;

ALTER TABLE oauth_authorization_codes
    ADD COLUMN IF NOT EXISTS code_challenge_method TEXT;
