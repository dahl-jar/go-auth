package testrows

import (
	"bytes"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func EqualOutboxRow(got, want postgresstoretest.OutboxRow) bool {
	return got.ID == want.ID &&
		got.Kind == want.Kind &&
		got.Recipient == want.Recipient &&
		(got.SealedToken == nil) == (want.SealedToken == nil) &&
		bytes.Equal(got.SealedToken, want.SealedToken) &&
		got.AttemptCount == want.AttemptCount &&
		sameUTC(got.ExpiresAt, want.ExpiresAt) &&
		sameUTC(got.NextAttemptAt, want.NextAttemptAt) &&
		sameUTC(got.CreatedAt, want.CreatedAt)
}
