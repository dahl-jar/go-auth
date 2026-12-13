SELECT username, email, password_hash, created_at, email_verified_at, deleted_at,
       signup_notice_sent_at, credential_version
FROM app_user WHERE user_id = $1;
