package postgresstoretest

import "time"

func UTC(actual, expected time.Time) bool {
	return actual.Location() == time.UTC && actual.Equal(expected)
}

func EqualTime(actual, expected *time.Time) bool {
	return actual == expected || actual != nil && expected != nil && actual.Equal(*expected)
}
