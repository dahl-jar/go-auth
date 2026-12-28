SELECT session_expires_at - expires_at = CASE WHEN refresh_token_id = 1
           THEN INTERVAL '1 day' ELSE INTERVAL '0' END AS matches
FROM refresh_token
ORDER BY refresh_token_id;
