WITH RECURSIVE blocked(pid) AS (
    SELECT pg_backend_pid()
    UNION
    SELECT locks.pid
    FROM pg_locks AS locks
    JOIN blocked ON blocked.pid = ANY(pg_blocking_pids(locks.pid))
    WHERE NOT locks.granted
)
SELECT count(*) = $1
FROM blocked
WHERE pid <> pg_backend_pid();
