package registration

import "context"

type Result struct {
	UserID          int64
	Outcome, Reason string
}

func RunTransaction(ctx context.Context, run func(ctx context.Context, work func(transaction Tx) error) error, work func(transaction Tx) (Result, error)) (Result, error) {
	var result Result
	err := run(ctx, func(transaction Tx) error {
		var workError error
		result, workError = work(transaction)
		return workError
	})
	return result, err
}
