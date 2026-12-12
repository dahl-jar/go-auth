SELECT user_id,
       password_hash,
       email_verified_at IS NOT NULL AS email_verified,
       credential_version
FROM app_user
WHERE deleted_at IS NULL
  AND (lower(username) = lower($1) OR email = $2)
ORDER BY (lower(username) = lower($1)) DESC
LIMIT 1 FOR UPDATE;
