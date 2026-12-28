ALTER TABLE refresh_token ALTER COLUMN session_id DROP NOT NULL;
INSERT INTO refresh_token (refresh_token_id, user_id, token_hash, expires_at, persistent)
OVERRIDING SYSTEM VALUE
SELECT 8, user_id, '8', expires_at, persistent
FROM refresh_token
WHERE refresh_token_id = 3;

UPDATE refresh_token
SET revoked_at = NOW(), replaced_by = 8
WHERE refresh_token_id = 3;
