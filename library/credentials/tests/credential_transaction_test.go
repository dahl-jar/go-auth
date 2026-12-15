package credentialstests

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
)

func TestShouldPreserveTransactionResult(t *testing.T) {
	fault := errors.New("fault")
	for _, test := range []struct {
		name                    string
		refusal, commit, cancel bool
		want                    error
	}{
		{name: "should delete links when committed"},
		{name: "should preserve refusal when rolled back", refusal: true, want: credentials.ErrInvalidToken},
		{name: "should preserve outcome when commit fails", commit: true, want: fault},
		{name: "should return no result when cancelled before begin", cancel: true, want: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := credentialstest.NewFixture(t)
			fixture.Seed(t)
			before := fixture.Prepare(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := credentials.Result{UserID: fixture.UserID, Outcome: "reset"}
			if test.refusal {
				want = credentials.Result{UserID: fixture.UserID, Reason: "token not found"}
			}
			if test.commit {
				fixture.Fault("commit", fault)
			}
			if test.cancel {
				cancel()
				want = credentials.Result{}
			}
			work := func(transaction credentials.Tx) (credentials.Result, error) {
				if err := transaction.DeleteResetTokens(ctx, fixture.UserID); err != nil {
					return credentials.Result{}, err
				}
				if test.refusal {
					return want, credentials.ErrInvalidToken
				}
				return want, nil
			}

			result, err := credentials.RunTransaction(ctx, fixture.Store.InTransaction, work)

			credentialstest.WantError(t, err, test.want)
			if result != want {
				t.Fatalf("transaction result = %+v, want %+v", result, want)
			}
			if test.want != nil {
				fixture.WantUnchanged(t, before, 0)
				return
			}
			wantOnlyOtherLink(t, fixture)
		})
	}
}

func wantOnlyOtherLink(t *testing.T, fixture *credentialstest.Fixture) {
	t.Helper()
	rows, err := fixture.Pool.Query(t.Context(), credentialstest.ReadLinks)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var owners []int64
	for rows.Next() {
		var owner int64
		if err := rows.Scan(&owner, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		owners = append(owners, owner)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(owners) != 1 || owners[0] != fixture.OtherID {
		t.Fatalf("remaining owners = %v, want only %d", owners, fixture.OtherID)
	}
}

func TestShouldTruncateCredentialTime(t *testing.T) {
	const input = "2026-12-15T12:00:00.123456789+01:00"
	const expected = "2026-12-15T11:00:00.123456Z"
	instant, err := time.Parse(time.RFC3339Nano, input)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	now := func() time.Time { reads++; return instant }

	result := credentials.NowUTC(now)

	if reads != 1 || result.Location() != time.UTC || result.Format(time.RFC3339Nano) != expected {
		t.Fatalf("clock read %d times, got %v, want one read at %s", reads, result, expected)
	}
}
