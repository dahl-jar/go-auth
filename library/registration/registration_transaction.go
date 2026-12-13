package registration

import "context"

type Result struct {
	UserID          int64
	Outcome, Reason string
}

func RunTransaction(ctx context.Context, store Store, work func(Tx) (Result, error)) (Result, error) {
	var r Result
	err := store.InTransaction(ctx, func(tx Tx) error {
		var workErr error
		r, workErr = work(tx)
		return workErr
	})
	return r, err
}
