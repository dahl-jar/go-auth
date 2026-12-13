SELECT refresh_token_id,
       user_id,
       expires_at,
       revoked_at,
       replaced_by,
       persistent
FROM refresh_token
WHERE token_hash = $1
FOR UPDATE;
