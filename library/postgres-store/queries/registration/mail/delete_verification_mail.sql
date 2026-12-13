DELETE FROM outbox WHERE kind = $1 AND recipient = $2;
