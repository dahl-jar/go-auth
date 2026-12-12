SELECT refresh_token_id,
       token_hash,
       user_id,
       issued_at,
       expires_at,
       persistent,
       revoked_at,
       replaced_by
FROM refresh_token
ORDER BY refresh_token_id;