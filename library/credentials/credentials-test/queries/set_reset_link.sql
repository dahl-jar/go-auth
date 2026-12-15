UPDATE password_reset_token
SET user_id = $2
WHERE token_hash = $1;
