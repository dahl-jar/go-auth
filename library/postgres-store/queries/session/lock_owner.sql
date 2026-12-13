SELECT u.user_id, u.credential_version, u.deleted_at IS NOT NULL AS deleted
FROM app_user AS u
INNER JOIN refresh_token AS rt ON rt.user_id = u.user_id
WHERE rt.token_hash = $1
FOR UPDATE OF u;
