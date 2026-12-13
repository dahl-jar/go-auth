DELETE FROM outbox WHERE id = $1 RETURNING now();
