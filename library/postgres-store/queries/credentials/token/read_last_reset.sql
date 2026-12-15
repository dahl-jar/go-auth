SELECT MAX(issued_at)
FROM password_reset_token
WHERE user_id = $1;
