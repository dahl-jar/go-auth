SELECT EXISTS (
    SELECT 1 FROM refresh_token
    WHERE user_id = $1
      AND session_id = $2::text::uuid
      AND revoked_at IS NULL
      AND replaced_by IS NULL
      AND expires_at > $3
);
