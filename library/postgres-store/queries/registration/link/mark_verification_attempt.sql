UPDATE verification_token AS v
SET attempts = CASE WHEN v.attempts <= $2 THEN v.attempts + 1 ELSE v.attempts END
WHERE v.token_hash = $1
  AND NOT EXISTS (SELECT 1 FROM app_user u WHERE u.email = v.email)
RETURNING v.email, v.expires_at, v.attempts;
