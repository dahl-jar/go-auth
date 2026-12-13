SELECT user_id, deleted_at IS NOT NULL, signup_notice_sent_at
FROM app_user
WHERE email = $1
FOR UPDATE;
