INSERT INTO app_user (username, email, password_hash, email_verified_at, deleted_at, credential_version)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING user_id;