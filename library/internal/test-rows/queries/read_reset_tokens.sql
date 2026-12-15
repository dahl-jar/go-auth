SELECT mail_id, user_id, token_hash, issued_at, expires_at, attempts
FROM password_reset_token
ORDER BY token_hash;
