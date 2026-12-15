SELECT id, kind, recipient, sealed_token, expires_at, attempt_count,
       next_attempt_at, created_at
FROM outbox
ORDER BY id;
