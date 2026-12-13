INSERT INTO outbox (kind, recipient, sealed_token, expires_at, attempt_count,
                    next_attempt_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id;
