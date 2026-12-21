WITH full_buckets AS (
    SELECT bucket.bucket_key
    FROM rate_limit_bucket AS bucket
    LEFT JOIN unnest($3::TEXT[], $4::BIGINT[], $5::BIGINT[]) AS current_limit (action, refill_tokens, refill_period_ns)
        ON current_limit.action = split_part(bucket.bucket_key, ':', 1)
    WHERE bucket.full_at_ns <= EXTRACT(EPOCH FROM $1::TIMESTAMPTZ) * 1000000000
        AND bucket.taken_at_ns + DIV(
            bucket.debt * COALESCE(current_limit.refill_period_ns, bucket.refill_period_ns) +
            bucket.debt_divisor * COALESCE(current_limit.refill_tokens, bucket.refill_tokens) - 1,
            bucket.debt_divisor * COALESCE(current_limit.refill_tokens, bucket.refill_tokens)
        ) <= EXTRACT(EPOCH FROM $1::TIMESTAMPTZ) * 1000000000
    ORDER BY bucket.full_at_ns, bucket.bucket_key
    LIMIT $2
    FOR UPDATE OF bucket SKIP LOCKED
)
DELETE FROM rate_limit_bucket AS bucket
USING full_buckets
WHERE bucket.bucket_key = full_buckets.bucket_key;
