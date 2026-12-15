package credentials

import (
	"errors"
)

var (
	ErrUninitialized = errors.New("credentials: uninitialized service")
	ErrInvalidEmail  = errors.New("credentials: invalid email")
	ErrInvalidToken  = errors.New("credentials: invalid or expired token")
	ErrWrongPassword = errors.New("credentials: wrong current password")
	ErrSamePassword  = errors.New("credentials: new password equals current password")
	ErrUserNotFound  = errors.New("credentials: user not found")
)
