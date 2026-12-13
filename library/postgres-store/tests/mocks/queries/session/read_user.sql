SELECT password_hash,
       credential_version
FROM app_user
WHERE user_id = $1;