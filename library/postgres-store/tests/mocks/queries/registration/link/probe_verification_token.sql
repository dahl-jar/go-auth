SELECT token_hash
FROM verification_token
WHERE token_hash = $1
FOR UPDATE NOWAIT;
