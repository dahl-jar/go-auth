UPDATE app_user
SET deleted_at = $2
WHERE user_id = $1
  AND deleted_at IS NULL;
