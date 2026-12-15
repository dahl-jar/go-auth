UPDATE app_user
SET email_verified_at = $2
WHERE user_id = $1
  AND email_verified_at IS NULL;
