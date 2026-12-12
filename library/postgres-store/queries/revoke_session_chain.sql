WITH RECURSIVE chain AS (
    SELECT refresh_token_id, replaced_by, user_id
    FROM refresh_token
    WHERE token_hash = $1
    UNION
    SELECT rt.refresh_token_id, rt.replaced_by, rt.user_id
    FROM refresh_token AS rt
    INNER JOIN chain AS c ON rt.refresh_token_id = c.replaced_by AND rt.user_id = c.user_id
)
UPDATE refresh_token
SET revoked_at = $2
WHERE refresh_token_id IN (SELECT refresh_token_id FROM chain)
  AND revoked_at IS NULL;
