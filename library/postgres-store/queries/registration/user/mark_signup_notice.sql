UPDATE app_user
SET signup_notice_sent_at = $2
WHERE user_id = $1;
