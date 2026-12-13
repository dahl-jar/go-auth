INSERT INTO refresh_token (user_id, token_hash, issued_at, expires_at, persistent)
VALUES ($1, $2, $3, $4, $5)
RETURNING refresh_token_id;
