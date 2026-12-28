UPDATE refresh_token AS original
SET revoked_at = $3,
    replaced_by = successor.refresh_token_id,
    session_id = successor.session_id
FROM refresh_token AS successor
WHERE original.refresh_token_id = $1
  AND successor.refresh_token_id = $2;
