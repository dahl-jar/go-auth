package testrows

import "time"

func equalTime(first, second *time.Time) bool {
	return first == second || first != nil && second != nil && first.Equal(*second)
}

func sameUTC(actual, expected time.Time) bool {
	return actual.Location() == time.UTC && actual.Equal(expected)
}
