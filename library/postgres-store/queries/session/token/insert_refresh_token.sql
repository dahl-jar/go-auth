INSERT INTO refresh_token
    (user_id, token_hash, issued_at, expires_at, persistent, session_id, session_expires_at)
VALUES ($1, $2, $3, $4, $5, $6::text::uuid, $7)
RETURNING refresh_token_id;
