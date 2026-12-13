SELECT pg_advisory_xact_lock(hashtextextended('go-auth:registration:email:' || $1, 0));
