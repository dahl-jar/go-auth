CREATE TABLE app_user (
    user_id BIGSERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email_verified_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    credential_version INTEGER NOT NULL DEFAULT 0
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
    CONSTRAINT chk_refresh_token_expires_after_issued
        CHECK (expires_at > issued_at)
);

CREATE INDEX idx_refresh_token_user_active ON refresh_token (user_id)
    WHERE revoked_at IS NULL;
CREATE INDEX idx_refresh_token_replaced_by ON refresh_token (replaced_by) WHERE replaced_by IS NOT NULL;
