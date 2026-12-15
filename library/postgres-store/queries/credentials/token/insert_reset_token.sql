INSERT INTO password_reset_token (user_id, token_hash, issued_at, expires_at)
VALUES ($1, $2, $3, $4);
