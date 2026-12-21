WITH full_buckets AS (
    SELECT bucket_key
    FROM rate_limit_bucket
    WHERE full_at_ns <= EXTRACT(EPOCH FROM $1::TIMESTAMPTZ) * 1000000000
    ORDER BY full_at_ns, bucket_key
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
DELETE FROM rate_limit_bucket AS bucket
USING full_buckets
WHERE bucket.bucket_key = full_buckets.bucket_key;
