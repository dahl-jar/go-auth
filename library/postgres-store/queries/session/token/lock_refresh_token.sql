SELECT refresh_token_id,
       user_id,
       expires_at,
       revoked_at,
       replaced_by,
       persistent,
       session_id::text,
       COALESCE(session_expires_at, expires_at) AS session_expires_at
FROM refresh_token
WHERE token_hash = $1
FOR UPDATE;
