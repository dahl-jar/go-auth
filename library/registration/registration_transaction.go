package registration

import "context"

type Result struct {
	UserID          int64
	Outcome, Reason string
}

func RunTransaction(ctx context.Context, run func(ctx context.Context, work func(tx Tx) error) error, work func(tx Tx) (Result, error)) (Result, error) {
	var r Result
	err := run(ctx, func(tx Tx) error {
		var workErr error
		r, workErr = work(tx)
		return workErr
	})
	return r, err
}
