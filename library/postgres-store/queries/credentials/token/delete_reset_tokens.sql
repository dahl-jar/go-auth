DELETE FROM password_reset_token
WHERE user_id = $1;
