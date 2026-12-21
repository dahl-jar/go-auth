WITH spent AS (
    INSERT INTO rate_limit_bucket AS bucket (bucket_key, taken_at_ns, debt, refill_tokens, refill_period_ns)
    VALUES (
        $1, EXTRACT(EPOCH FROM $5::TIMESTAMPTZ) * 1000000000,
        $4::BIGINT::NUMERIC, $3::BIGINT, $4::BIGINT
    )
    ON CONFLICT (bucket_key) DO UPDATE
    SET taken_at_ns = GREATEST(bucket.taken_at_ns, EXCLUDED.taken_at_ns),
        debt = EXCLUDED.debt + GREATEST(0,
            DIV(bucket.debt * EXCLUDED.refill_period_ns + bucket.refill_period_ns - 1, bucket.refill_period_ns) -
            GREATEST(0, EXCLUDED.taken_at_ns - bucket.taken_at_ns) * EXCLUDED.refill_tokens),
        refill_tokens = EXCLUDED.refill_tokens,
        refill_period_ns = EXCLUDED.refill_period_ns
    WHERE (
        SELECT CASE
            WHEN excess <= 0 THEN TRUE
            ELSE set_config(
                'go_auth.retry_ns',
                LEAST(
                    GREATEST(0, bucket.taken_at_ns - EXCLUDED.taken_at_ns) +
                    DIV(excess + EXCLUDED.refill_tokens - 1, EXCLUDED.refill_tokens),
                    9223372036854775807::NUMERIC
                )::BIGINT::TEXT,
                TRUE
            ) IS NULL
        END
        FROM (
            SELECT DIV(bucket.debt * EXCLUDED.refill_period_ns + bucket.refill_period_ns - 1, bucket.refill_period_ns) -
                GREATEST(0, EXCLUDED.taken_at_ns - bucket.taken_at_ns) * EXCLUDED.refill_tokens -
                ($2::BIGINT::NUMERIC - 1) * EXCLUDED.debt AS excess
        ) AS balance
    )
    RETURNING 0::BIGINT AS wait_ns
)
SELECT COALESCE(
    (SELECT wait_ns FROM spent),
    current_setting('go_auth.retry_ns')::BIGINT
);
