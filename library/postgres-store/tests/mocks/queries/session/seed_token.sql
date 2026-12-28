INSERT INTO refresh_token (token_hash, user_id, expires_at, issued_at, persistent, session_id)
VALUES ($1, $2, $3, $4, $5, $6::text::uuid)
RETURNING refresh_token_id;
