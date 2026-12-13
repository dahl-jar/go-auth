SELECT email, issued_at, expires_at, attempts FROM verification_token WHERE token_hash = $1;
