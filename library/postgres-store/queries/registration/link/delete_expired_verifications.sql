WITH expired AS (
    SELECT token_hash
    FROM verification_token
    WHERE expires_at <= $1
    ORDER BY expires_at, token_hash
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
DELETE FROM verification_token AS v
USING expired
WHERE v.token_hash = expired.token_hash;
