BEGIN;
SET LOCAL lock_timeout = '5s';
UPDATE app_user
SET email = lower(email)
WHERE email <> lower(email);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'app_user'::regclass
          AND conname = 'chk_app_user_email_lower'
    ) THEN
        ALTER TABLE app_user
            ADD CONSTRAINT chk_app_user_email_lower CHECK (email = lower(email)) NOT VALID;
    END IF;
END;
$$;

ALTER TABLE app_user VALIDATE CONSTRAINT chk_app_user_email_lower;

ALTER TABLE app_user
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS signup_notice_sent_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS verification_token (
    token_hash TEXT PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT chk_verification_token_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT chk_verification_token_attempts CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS idx_verification_token_email_issued ON verification_token (email, issued_at);
CREATE INDEX IF NOT EXISTS idx_verification_token_expires ON verification_token (expires_at, token_hash);
CREATE INDEX IF NOT EXISTS idx_refresh_token_user ON refresh_token (user_id);
COMMIT;
