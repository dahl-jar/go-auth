UPDATE password_reset_token
SET user_id = $2, attempts = $3, expires_at = $4
WHERE token_hash = $1;
