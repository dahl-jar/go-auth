UPDATE refresh_token AS current_token
SET revoked_at = $2
FROM refresh_token AS presented
WHERE presented.token_hash = $1
  AND current_token.user_id = presented.user_id
  AND current_token.session_id = presented.session_id
  AND current_token.revoked_at IS NULL
  AND current_token.replaced_by IS NULL;
