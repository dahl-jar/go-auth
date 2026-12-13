UPDATE outbox
SET next_attempt_at = least(expires_at, now() +
    round($3::bigint::numeric / 1000)::bigint * interval '1 microsecond')
WHERE id = $1 AND attempt_count = $2;
