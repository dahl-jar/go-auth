ALTER TABLE refresh_token ADD CONSTRAINT reject_session_change CHECK (revoked_at IS NULL) NOT VALID;
