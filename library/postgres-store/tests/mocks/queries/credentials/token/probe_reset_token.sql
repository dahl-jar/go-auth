SELECT 1 FROM password_reset_token WHERE token_hash = $1 FOR UPDATE NOWAIT;
