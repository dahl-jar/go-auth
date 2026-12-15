INSERT INTO password_reset_token (token_hash, user_id, issued_at, expires_at)
SELECT number::text, $2, $3::timestamptz - INTERVAL '1 minute', $3
FROM generate_series(1, $1::integer) AS series(number);
