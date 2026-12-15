SELECT email, token_hash, issued_at, expires_at, attempts
FROM verification_token
ORDER BY email, issued_at, token_hash;
