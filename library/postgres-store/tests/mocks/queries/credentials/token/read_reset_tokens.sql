SELECT token_hash, user_id, issued_at, expires_at, attempts
FROM password_reset_token
ORDER BY token_hash;
