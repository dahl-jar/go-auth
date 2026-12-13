UPDATE outbox SET next_attempt_at = now(), expires_at = now()
WHERE id = $1 RETURNING now();
