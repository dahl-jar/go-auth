SELECT refresh_token_id,
       user_id,
       expires_at,
       revoked_at,
       replaced_by,
       persistent,
       session_id::text
FROM refresh_token
WHERE token_hash = $1
FOR UPDATE;
