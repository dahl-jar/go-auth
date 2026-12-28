SELECT user_id
FROM app_user
WHERE user_id = $1
FOR UPDATE;
