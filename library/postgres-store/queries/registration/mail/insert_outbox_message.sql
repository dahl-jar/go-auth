INSERT INTO outbox (kind, recipient, sealed_token, expires_at, next_attempt_at, created_at)
VALUES ($1, $2, $3, $4, $5, $5)
RETURNING id;
