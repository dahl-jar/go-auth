BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE refresh_token ADD COLUMN IF NOT EXISTS session_id UUID;
WITH RECURSIVE sessions AS (
    SELECT last_token.refresh_token_id,
           last_token.user_id,
           gen_random_uuid() AS session_id
    FROM refresh_token AS last_token
    WHERE last_token.session_id IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM refresh_token AS successor
          WHERE successor.refresh_token_id = last_token.replaced_by
            AND successor.user_id = last_token.user_id
      )
    UNION ALL
    SELECT prior.refresh_token_id,
           prior.user_id,
           sessions.session_id
    FROM sessions
    INNER JOIN refresh_token AS prior
        ON prior.replaced_by = sessions.refresh_token_id
       AND prior.user_id = sessions.user_id
)
UPDATE refresh_token AS token
SET session_id = sessions.session_id
FROM sessions
WHERE token.refresh_token_id = sessions.refresh_token_id;
ALTER TABLE refresh_token ALTER COLUMN session_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS idx_refresh_token_session_id_user_id
    ON refresh_token (session_id, user_id)
    WHERE revoked_at IS NULL AND replaced_by IS NULL;
COMMIT;
