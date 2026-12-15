UPDATE password_reset_token
SET attempts = CASE WHEN attempts <= $2 THEN attempts + 1 ELSE attempts END
WHERE token_hash = $1
RETURNING user_id, expires_at, attempts;
