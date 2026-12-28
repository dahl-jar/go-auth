UPDATE refresh_token
SET session_expires_at = expires_at + INTERVAL '1 day'
WHERE refresh_token_id = 1;
