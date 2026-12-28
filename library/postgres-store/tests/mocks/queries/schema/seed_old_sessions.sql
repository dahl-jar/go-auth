INSERT INTO refresh_token
    (refresh_token_id, user_id, token_hash, expires_at, persistent, revoked_at, replaced_by)
OVERRIDING SYSTEM VALUE
SELECT seed.id, account.user_id, seed.id::text, NOW() + INTERVAL '1 day',
       FALSE, CASE WHEN seed.ended THEN NOW() END, seed.next_id
FROM (VALUES (1, $1::text, TRUE, 2), (2, $1, TRUE, 3), (3, $1, FALSE, NULL),
             (4, $1, FALSE, NULL), (5, $1, TRUE, 6), (6, $1, TRUE, NULL),
             (7, $2::text, TRUE, 3)) AS seed(id, owner_name, ended, next_id)
JOIN app_user AS account ON account.username = seed.owner_name;
