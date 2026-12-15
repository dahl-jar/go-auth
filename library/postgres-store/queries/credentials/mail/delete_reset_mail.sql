DELETE FROM outbox
WHERE id IN (
    SELECT mail_id FROM password_reset_token
    WHERE user_id = $1 AND mail_id IS NOT NULL
);
