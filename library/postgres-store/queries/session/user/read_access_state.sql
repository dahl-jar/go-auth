SELECT account.credential_version,
       EXISTS (
           SELECT 1 FROM refresh_token AS token
           WHERE token.user_id = account.user_id
             AND token.session_id = $2::text::uuid
             AND token.revoked_at IS NULL
             AND token.replaced_by IS NULL
             AND token.expires_at > $3
       ) AS active
FROM app_user AS account
WHERE account.user_id = $1
  AND account.deleted_at IS NULL;
