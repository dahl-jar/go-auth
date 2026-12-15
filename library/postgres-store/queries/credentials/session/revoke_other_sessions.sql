UPDATE refresh_token
SET revoked_at = $3
WHERE user_id = $1
  AND revoked_at IS NULL
  AND ($2::text = '' OR token_hash <> $2 OR expires_at <= $3);
