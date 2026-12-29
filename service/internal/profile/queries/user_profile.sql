SELECT username, email, email_verified_at IS NOT NULL
FROM app_user
WHERE user_id = $1 AND deleted_at IS NULL
