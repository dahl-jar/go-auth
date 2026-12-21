WITH spent AS (
    INSERT INTO rate_limit_bucket AS bucket (bucket_key, taken_at_ns, debt, debt_divisor, refill_tokens, refill_period_ns)
    VALUES (
        $1, EXTRACT(EPOCH FROM $5::TIMESTAMPTZ) * 1000000000,
        1, 1, $3::BIGINT, $4::BIGINT
    )
    ON CONFLICT (bucket_key) DO UPDATE
    SET taken_at_ns = GREATEST(bucket.taken_at_ns, EXCLUDED.taken_at_ns),
        (debt, debt_divisor) = (
            SELECT DIV(remaining + scale, GCD(remaining, scale)), DIV(scale, GCD(remaining, scale))
            FROM (
                SELECT GREATEST(0, bucket.debt * EXCLUDED.refill_period_ns -
                        GREATEST(0, EXCLUDED.taken_at_ns - bucket.taken_at_ns) * EXCLUDED.refill_tokens * bucket.debt_divisor) AS remaining,
                    bucket.debt_divisor * EXCLUDED.refill_period_ns AS scale
            ) AS refilled
        ),
        refill_tokens = EXCLUDED.refill_tokens,
        refill_period_ns = EXCLUDED.refill_period_ns
    WHERE (
        SELECT CASE
            WHEN excess <= 0 THEN TRUE
            ELSE set_config(
                'go_auth.retry_ns',
                LEAST(
                    GREATEST(0, bucket.taken_at_ns - EXCLUDED.taken_at_ns) +
                    DIV(excess + rate - 1, rate),
                    9223372036854775807::NUMERIC
                )::BIGINT::TEXT,
                TRUE
            ) IS NULL
        END
        FROM (
            SELECT (bucket.debt - ($2::BIGINT::NUMERIC - 1) * bucket.debt_divisor) * EXCLUDED.refill_period_ns -
                GREATEST(0, EXCLUDED.taken_at_ns - bucket.taken_at_ns) * EXCLUDED.refill_tokens * bucket.debt_divisor AS excess,
                bucket.debt_divisor * EXCLUDED.refill_tokens AS rate
        ) AS balance
    )
    RETURNING 0::BIGINT AS wait_ns
)
SELECT COALESCE(
    (SELECT wait_ns FROM spent),
    current_setting('go_auth.retry_ns')::BIGINT
);
