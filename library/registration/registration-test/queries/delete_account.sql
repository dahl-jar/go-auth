UPDATE app_user SET deleted_at = $2 WHERE email = lower($1);
