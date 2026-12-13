SELECT refresh_token_id
FROM refresh_token
WHERE refresh_token_id = $1
FOR UPDATE NOWAIT;