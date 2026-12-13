SELECT count(*) = $2
FROM pg_locks
WHERE locktype = $1
  AND NOT granted
  AND pg_backend_pid() = ANY(pg_blocking_pids(pid));
