UPDATE app_user
SET password_hash = $2
WHERE user_id = $1
  AND deleted_at IS NULL;
