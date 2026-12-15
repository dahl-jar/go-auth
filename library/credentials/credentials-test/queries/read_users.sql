SELECT user_id, username, email, password_hash, credential_version,
       created_at, email_verified_at, deleted_at, signup_notice_sent_at
FROM app_user
ORDER BY user_id;
