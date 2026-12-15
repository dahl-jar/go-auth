UPDATE app_user
SET username = $2, email = $3, password_hash = $4, deleted_at = $5, email_verified_at = $6
WHERE user_id = $1;
