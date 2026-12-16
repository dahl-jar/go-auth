SELECT EXISTS (
    SELECT 1 FROM outbox
    WHERE id = $1 AND attempt_count = $2
);
