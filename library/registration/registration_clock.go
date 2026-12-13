package registration

import "time"

func NowUTC(now func() time.Time) time.Time {
	return now().UTC().Truncate(time.Microsecond)
}
