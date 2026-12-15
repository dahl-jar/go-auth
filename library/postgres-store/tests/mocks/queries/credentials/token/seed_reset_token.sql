INSERT INTO password_reset_token (token_hash, user_id, issued_at, expires_at, attempts, mail_id)
VALUES ($1, $2, $3, $4, $5, NULLIF($6::bigint, 0));
