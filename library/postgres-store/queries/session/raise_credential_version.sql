UPDATE app_user
SET credential_version = credential_version + 1
WHERE user_id = $1;
