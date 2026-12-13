BEGIN;
SET LOCAL lock_timeout = '5s';
CREATE TABLE IF NOT EXISTS outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL,
    recipient TEXT NOT NULL,
    sealed_token BYTEA,
    expires_at TIMESTAMPTZ NOT NULL,
    attempt_count BIGINT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_outbox_kind CHECK (kind <> ''),
    CONSTRAINT chk_outbox_recipient CHECK (recipient <> ''),
    CONSTRAINT chk_outbox_sealed_token CHECK (sealed_token IS NULL OR octet_length(sealed_token) > 0)
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox (next_attempt_at, id);
CREATE INDEX IF NOT EXISTS idx_outbox_recipient_kind ON outbox (recipient, kind);
COMMIT;
