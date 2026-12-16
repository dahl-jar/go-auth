WITH eligible AS (
    SELECT user_id
    FROM app_user
    WHERE deleted_at < $1
    ORDER BY deleted_at, user_id
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
DELETE FROM app_user AS u
USING eligible
WHERE u.user_id = eligible.user_id;
