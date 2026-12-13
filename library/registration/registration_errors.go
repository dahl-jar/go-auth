package registration

import "errors"

var (
	ErrUninitialized   = errors.New("registration: uninitialized service")
	ErrInvalidUsername = errors.New("registration: invalid username")
	ErrInvalidEmail    = errors.New("registration: invalid email")
	ErrUsernameTaken   = errors.New("registration: username taken")
	ErrInvalidToken    = errors.New("registration: invalid or expired token")
)
