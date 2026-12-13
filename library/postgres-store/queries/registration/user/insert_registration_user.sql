INSERT INTO app_user (username, email, password_hash, created_at, email_verified_at)
VALUES ($1, $2, $3, $4, $4)
RETURNING user_id;
