INSERT INTO refresh_token (token_hash, user_id, expires_at, issued_at, persistent)
VALUES ($1, $2, $3, $4, $5)
RETURNING refresh_token_id;