INSERT INTO password_reset_token (user_id, token_hash, mail_id, issued_at, expires_at)
VALUES ($1, $2, $3, $4, $5);
