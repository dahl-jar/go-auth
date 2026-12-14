package sessionhttp

import "errors"

var (
	errMissingSessions   = errors.New("sessionhttp: Sessions is required")
	errRefreshPath       = errors.New("sessionhttp: RefreshPath must start with /")
	errSameSite          = errors.New("sessionhttp: SameSite must be Strict or Lax")
	errMaxBodyBytes      = errors.New("sessionhttp: MaxBodyBytes must be non-negative")
	errAccessCookieName  = errors.New("sessionhttp: AccessCookieName must be a valid cookie name")
	errRefreshCookieName = errors.New("sessionhttp: RefreshCookieName must be a valid cookie name")
	errEqualCookieNames  = errors.New("sessionhttp: AccessCookieName and RefreshCookieName must differ")
	errHostRefreshPath   = errors.New("sessionhttp: RefreshCookieName with prefix __Host- requires RefreshPath /")
	errRefreshPathBytes  = errors.New("sessionhttp: RefreshPath contains an invalid cookie path byte")
	errTrustedOrigins    = errors.New("sessionhttp: TrustedOrigins contains an invalid origin")
)
