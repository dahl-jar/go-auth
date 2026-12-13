INSERT INTO app_user (
    username, email, password_hash, created_at, email_verified_at, deleted_at,
    signup_notice_sent_at, credential_version
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING user_id;
