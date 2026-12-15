SELECT EXISTS (
    SELECT 1
    FROM pg_locks AS waiting
    INNER JOIN pg_locks AS holder
        ON holder.transactionid = waiting.transactionid
        AND holder.pid = ANY(pg_blocking_pids(waiting.pid))
    INNER JOIN pg_stat_activity AS waiter ON waiter.pid = waiting.pid
    INNER JOIN pg_stat_activity AS blocker ON blocker.pid = holder.pid
    WHERE waiting.locktype = 'transactionid'
        AND NOT waiting.granted
        AND holder.granted
        AND waiter.datname = current_database()
        AND blocker.datname = current_database()
);
