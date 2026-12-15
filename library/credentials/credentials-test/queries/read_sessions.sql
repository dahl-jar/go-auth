SELECT user_id, token_hash, expires_at, revoked_at
FROM refresh_token
ORDER BY token_hash;
