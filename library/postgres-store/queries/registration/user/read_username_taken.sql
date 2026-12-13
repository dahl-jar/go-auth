SELECT EXISTS (
    SELECT 1 FROM app_user WHERE lower(username) = lower($1)
);
