SELECT EXISTS (
    SELECT 1 FROM pg_locks AS waiter
    JOIN pg_locks AS holder USING (database, classid, objid, objsubid)
    WHERE waiter.database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND waiter.locktype = 'advisory' AND waiter.mode = 'ExclusiveLock'
      AND holder.locktype = 'advisory' AND holder.mode = 'ExclusiveLock'
      AND NOT waiter.granted AND holder.granted
      AND holder.pid = ANY(pg_blocking_pids(waiter.pid))
);
