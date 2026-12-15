package password

import "errors"

func IsRejected(err error) bool {
	return errors.Is(err, ErrTooShort) ||
		errors.Is(err, ErrOverMaxLength) ||
		errors.Is(err, ErrCommon) ||
		errors.Is(err, ErrTooLong)
}
