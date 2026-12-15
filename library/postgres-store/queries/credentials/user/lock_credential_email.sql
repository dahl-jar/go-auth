SELECT user_id, email, password_hash, deleted_at IS NOT NULL
FROM app_user
WHERE email = $1
FOR UPDATE;
