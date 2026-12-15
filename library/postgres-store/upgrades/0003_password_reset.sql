BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS password_reset_token (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_user (user_id) ON DELETE CASCADE,
    mail_id BIGINT,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT chk_password_reset_token_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT chk_password_reset_token_attempts CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS idx_password_reset_token_user_issued ON password_reset_token (user_id, issued_at);
CREATE INDEX IF NOT EXISTS idx_password_reset_token_expires ON password_reset_token (expires_at, token_hash);

COMMIT;
