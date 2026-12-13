SELECT email, expires_at, attempts
FROM verification_token
WHERE token_hash = $1
FOR UPDATE;
