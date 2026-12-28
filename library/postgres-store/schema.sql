CREATE TABLE app_user (
    user_id BIGSERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email_verified_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    credential_version INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signup_notice_sent_at TIMESTAMPTZ,
    CONSTRAINT chk_app_user_email_lower CHECK (email = lower(email))
);

CREATE UNIQUE INDEX idx_app_user_username_lower ON app_user (lower(username));
CREATE INDEX idx_app_user_email ON app_user (email);
CREATE INDEX idx_app_user_deleted ON app_user (deleted_at)
    WHERE deleted_at IS NOT NULL;

CREATE TABLE refresh_token (
    refresh_token_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_user(user_id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    replaced_by BIGINT REFERENCES refresh_token(refresh_token_id) ON DELETE NO ACTION,
    persistent BOOLEAN NOT NULL,
    session_id UUID NOT NULL,
    session_expires_at TIMESTAMPTZ,
    CONSTRAINT chk_refresh_token_session_expiry
        CHECK (expires_at <= session_expires_at),
    CONSTRAINT chk_refresh_token_expires_after_issued
        CHECK (expires_at > issued_at)
);

CREATE INDEX idx_refresh_token_session_id_user_id
    ON refresh_token (session_id, user_id)
    WHERE revoked_at IS NULL AND replaced_by IS NULL;
CREATE INDEX idx_refresh_token_user_active ON refresh_token (user_id)
    WHERE revoked_at IS NULL;
CREATE INDEX idx_refresh_token_replaced_by ON refresh_token (replaced_by) WHERE replaced_by IS NOT NULL;

CREATE TABLE outbox (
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
CREATE INDEX idx_outbox_due ON outbox (next_attempt_at, id);
CREATE INDEX idx_outbox_recipient_kind ON outbox (recipient, kind);

CREATE TABLE verification_token (
    token_hash TEXT PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT chk_verification_token_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT chk_verification_token_attempts CHECK (attempts >= 0)
);

CREATE INDEX idx_verification_token_email_issued ON verification_token (email, issued_at);
CREATE INDEX idx_verification_token_expires ON verification_token (expires_at, token_hash);
CREATE INDEX idx_refresh_token_user ON refresh_token (user_id);

CREATE TABLE password_reset_token (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_user (user_id) ON DELETE CASCADE,
    mail_id BIGINT,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT chk_password_reset_token_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT chk_password_reset_token_attempts CHECK (attempts >= 0)
);

CREATE INDEX idx_password_reset_token_user_issued ON password_reset_token (user_id, issued_at);
CREATE INDEX idx_password_reset_token_expires ON password_reset_token (expires_at, token_hash);

CREATE TABLE rate_limit_bucket (
    bucket_key TEXT CONSTRAINT rate_limit_bucket_pkey PRIMARY KEY,
    taken_at_ns NUMERIC NOT NULL,
    debt NUMERIC NOT NULL,
    debt_divisor NUMERIC NOT NULL,
    refill_tokens BIGINT NOT NULL,
    refill_period_ns BIGINT NOT NULL,
    full_at_ns NUMERIC GENERATED ALWAYS AS (
        taken_at_ns + DIV(debt * refill_period_ns + debt_divisor * refill_tokens - 1, debt_divisor * refill_tokens)
    ) STORED NOT NULL,
    CONSTRAINT chk_rate_limit_bucket_debt CHECK (debt > 0),
    CONSTRAINT chk_rate_limit_bucket_debt_divisor CHECK (debt_divisor > 0),
    CONSTRAINT chk_rate_limit_bucket_refill CHECK (refill_tokens > 0),
    CONSTRAINT chk_rate_limit_bucket_period CHECK (refill_period_ns > 0)
);
CREATE INDEX idx_rate_limit_bucket_full ON rate_limit_bucket (full_at_ns, bucket_key);
