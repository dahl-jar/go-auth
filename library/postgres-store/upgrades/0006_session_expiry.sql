BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE refresh_token ADD COLUMN IF NOT EXISTS session_expires_at TIMESTAMPTZ;
UPDATE refresh_token
SET session_expires_at = expires_at
WHERE session_expires_at IS NULL;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'refresh_token'::regclass
          AND conname = 'chk_refresh_token_session_expiry'
    ) THEN
        ALTER TABLE refresh_token ADD CONSTRAINT chk_refresh_token_session_expiry
            CHECK (expires_at <= session_expires_at);
    END IF;
END $$;
COMMIT;
