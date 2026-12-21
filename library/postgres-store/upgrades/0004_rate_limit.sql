BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS rate_limit_bucket (
    bucket_key TEXT CONSTRAINT rate_limit_bucket_pkey PRIMARY KEY,
    taken_at_ns NUMERIC NOT NULL,
    debt NUMERIC NOT NULL,
    refill_tokens BIGINT NOT NULL,
    refill_period_ns BIGINT NOT NULL,
    full_at_ns NUMERIC GENERATED ALWAYS AS (
        taken_at_ns + DIV(debt + refill_tokens - 1, refill_tokens)
    ) STORED NOT NULL,
    CONSTRAINT chk_rate_limit_bucket_debt CHECK (debt > 0),
    CONSTRAINT chk_rate_limit_bucket_refill CHECK (refill_tokens > 0),
    CONSTRAINT chk_rate_limit_bucket_period CHECK (refill_period_ns > 0)
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_bucket_full ON rate_limit_bucket (full_at_ns, bucket_key);

COMMIT;
