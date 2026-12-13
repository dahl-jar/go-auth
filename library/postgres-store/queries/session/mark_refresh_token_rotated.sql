UPDATE refresh_token
SET revoked_at = $3,
    replaced_by = $2
WHERE refresh_token_id = $1
  AND revoked_at IS NULL;
