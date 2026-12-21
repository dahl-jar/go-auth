package mocks

import (
	_ "embed"
	"time"
)

//go:embed queries/rate-limit/lock_bucket_table.sql
var LockBucketTable string

//go:embed queries/rate-limit/bucket_writers_waiting.sql
var BucketWritersWaiting string

//go:embed queries/rate-limit/lock_full_bucket.sql
var LockFullBucket string

const (
	early          = 500 * time.Millisecond
	beforeBoundary = 1_333_333 * time.Microsecond
	afterBoundary  = 1_333_334 * time.Microsecond
	emptyWait      = 666_666_667 * time.Nanosecond
	earlyWait      = 166_666_667 * time.Nanosecond
	halfWait       = 333_333_334 * time.Nanosecond
	skewWait       = 833_333_334 * time.Nanosecond
	boundaryWait   = 334 * time.Nanosecond
	idleTime       = time.Minute
)

var RefillSteps = []struct{ Offset, Wait time.Duration }{
	{0, 0},
	{0, 0},
	{0, emptyWait},
	{early, earlyWait},
	{time.Second, 0},
	{time.Second, halfWait},
	{early, skewWait},
	{beforeBoundary, boundaryWait},
	{afterBoundary, 0},
	{idleTime, 0},
	{idleTime, 0},
	{idleTime, emptyWait},
}
