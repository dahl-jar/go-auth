WITH expired AS (
    SELECT token_hash
    FROM password_reset_token
    WHERE expires_at <= $1
    ORDER BY expires_at, token_hash
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
DELETE FROM password_reset_token AS t
USING expired
WHERE t.token_hash = expired.token_hash;
