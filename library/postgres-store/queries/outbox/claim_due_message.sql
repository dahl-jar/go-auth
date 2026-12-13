UPDATE outbox
SET next_attempt_at = now() +
        round(($1::bigint::numeric +
            least($3::bigint::numeric, $2::bigint::numeric *
                power(2::numeric, least(63, greatest(0, attempt_count)))))
            / 1000)::bigint * interval '1 microsecond',
    attempt_count = CASE WHEN attempt_count = 9223372036854775807
                         THEN attempt_count ELSE attempt_count + 1 END
WHERE id = (
    SELECT id FROM outbox
    WHERE next_attempt_at <= now()
    ORDER BY next_attempt_at, id
    LIMIT 1 FOR UPDATE SKIP LOCKED
)
RETURNING id, kind, recipient, sealed_token, expires_at, attempt_count,
          greatest(-9223372036854775, least(9223372036854775,
              (extract(epoch FROM expires_at) - extract(epoch FROM now()))
              * 1000000))::bigint;
