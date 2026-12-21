SELECT count(DISTINCT pid) >= 2
FROM pg_locks
WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND relation = 'rate_limit_bucket'::regclass
  AND mode = 'RowExclusiveLock'
  AND NOT granted;
