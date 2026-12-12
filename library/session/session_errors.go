package session

import "errors"

var (
	ErrInvalidCredentials   = errors.New("session: invalid credentials")
	ErrEmailNotVerified     = errors.New("session: email not verified")
	ErrInvalidRefreshToken  = errors.New("session: invalid refresh token")
	ErrUserNotFound         = errors.New("session: user not found")
	ErrRefreshTokenNotFound = errors.New("session: refresh token not found")
)
