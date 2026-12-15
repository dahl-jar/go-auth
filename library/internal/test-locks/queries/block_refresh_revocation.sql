ALTER TABLE refresh_token ADD CONSTRAINT no_revoke CHECK (revoked_at IS NULL) NOT VALID;
