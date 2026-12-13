INSERT INTO verification_token (email, token_hash, issued_at, expires_at)
VALUES ($1, $2, $3, $4);
