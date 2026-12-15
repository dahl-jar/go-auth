SELECT user_id, expires_at, attempts
FROM password_reset_token
WHERE token_hash = $1
FOR UPDATE;
