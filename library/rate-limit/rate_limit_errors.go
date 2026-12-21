package ratelimit

import "errors"

var (
	ErrUninitialized       = errors.New("ratelimit: uninitialized service")
	errMissingStore        = errors.New("ratelimit: missing store")
	errInvalidPurgeBatch   = errors.New("ratelimit: PurgeBatch requires at least 1")
	errUnknownAction       = errors.New("ratelimit: unknown action")
	errInvalidCapacity     = errors.New("ratelimit: Capacity requires at least 1")
	errInvalidRefillTokens = errors.New("ratelimit: RefillTokens requires at least 1")
	errInvalidRefillPeriod = errors.New("ratelimit: RefillPeriod requires at least one second")
	errInvalidTrustedProxy = errors.New("ratelimit: invalid trusted proxy")
)
