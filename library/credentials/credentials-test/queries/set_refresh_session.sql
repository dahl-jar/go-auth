UPDATE refresh_token
SET expires_at = $2, revoked_at = $3
WHERE token_hash = $1;
