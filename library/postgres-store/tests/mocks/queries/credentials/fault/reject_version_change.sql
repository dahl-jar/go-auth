ALTER TABLE app_user ADD CONSTRAINT reject_version_change CHECK (credential_version = 7);
