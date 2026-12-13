SELECT EXISTS (
    SELECT 1 FROM pg_locks
    WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND locktype = 'advisory' AND mode = 'ExclusiveLock'
      AND granted AND pid <> pg_backend_pid()
);
