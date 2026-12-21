SELECT bucket_key
FROM rate_limit_bucket
WHERE bucket_key <> $1
FOR UPDATE;
