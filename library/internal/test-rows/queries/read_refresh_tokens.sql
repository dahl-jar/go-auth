SELECT refresh_token_id, user_id, token_hash, issued_at, expires_at,
       persistent, revoked_at, replaced_by
FROM refresh_token
ORDER BY refresh_token_id;
