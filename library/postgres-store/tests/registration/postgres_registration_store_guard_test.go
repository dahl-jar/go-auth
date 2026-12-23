package registrationstoretests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func TestShouldRejectUninitializedRegistrationStore(t *testing.T) {
	ctx := postgresstoretest.Canceled(t.Context())
	for name, store := range map[string]*postgresstore.RegistrationStore{"nil store": nil, "missing pool": {}} {
		t.Run(name, func(t *testing.T) {
			checkRejectedRegistration(t, ctx, store, postgresstoretest.WantUninitialized)
		})
	}
}

func TestShouldSkipCanceledWork(t *testing.T) {
	t.Run("should reject work on cancellation", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		checkRejectedRegistration(t, postgresstoretest.Canceled(fixture.ctx), fixture.store, func(t *testing.T, err error) {
			t.Helper()
			testlogs.WantError(t, err, context.Canceled)
		})
	})
	t.Run("should reject work on closed pool", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		closed := testlocks.ClosePool(t, fixture.pool)
		checkRejectedTransaction(t, fixture.ctx, fixture.store, func(t *testing.T, err error) {
			t.Helper()
			testlogs.WantError(t, err, closed)
		})
	})
}

func checkRejectedRegistration(t *testing.T, ctx context.Context, store verification.Store, wantFailure func(*testing.T, error)) {
	t.Helper()
	t.Run("should not mark attempts", func(t *testing.T) {
		digest := mocks.FirstDigest

		verificationLink, err := store.MarkAttempt(ctx, digest, mocks.AttemptLimit)

		if verificationLink != nil {
			t.Fatal("failed store returned a verification")
		}
		wantFailure(t, err)
	})
	t.Run("should not check usernames", func(t *testing.T) {
		username := mocks.RegistrationUser

		taken, err := store.UsernameTaken(ctx, username)

		if taken {
			t.Fatal("failed store returned a reservation")
		}
		wantFailure(t, err)
	})
	checkRejectedTransaction(t, ctx, store, wantFailure)
	t.Run("should not purge links", func(t *testing.T) {
		cutoff := mocks.RegistrationTime()

		count, err := store.DeleteExpiredVerifications(ctx, cutoff, 1)

		if count != 0 {
			t.Fatal("failed store returned a deletion count")
		}
		wantFailure(t, err)
	})
}

func checkRejectedTransaction(t *testing.T, ctx context.Context, store verification.Store, wantFailure func(*testing.T, error)) {
	t.Helper()
	t.Run("should not run work", func(t *testing.T) {
		calls := 0

		err := store.InTransaction(ctx, func(registration.Tx) error { calls++; return nil })

		if calls != 0 {
			t.Fatal("failed store ran work")
		}
		wantFailure(t, err)
	})
}

func TestShouldRejectMissingWrites(t *testing.T) {
	fixture := newRegistrationFixture(t)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		return transaction.MarkNotice(fixture.ctx, mocks.MissingID, fixture.now)
	})

	wantMissingRow(t, err)
}

func TestShouldRollbackInterruptedWork(t *testing.T) {
	stop := errors.New("stop registration")
	for _, tc := range []struct {
		name   string
		want   error
		panics bool
	}{
		{"should roll back a callback error", stop, false},
		{"should roll back before propagating panic", stop, true},
		{"should roll back on cancellation", context.Canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			ctx, cancel := context.WithCancel(fixture.ctx)
			defer cancel()
			inserted := false

			value, err := runInterruptedTransaction(ctx, fixture.store, func(transaction registration.Tx) error {
				if err := fixture.insertFirstVerification(ctx, transaction); err != nil {
					return err
				}
				inserted = true
				if tc.panics {
					panic(stop)
				}
				if errors.Is(tc.want, context.Canceled) {
					cancel()
					return nil
				}
				return stop
			})

			if !inserted {
				t.Fatal("callback did not insert")
			}
			if tc.panics {
				cause, ok := value.(error)
				if !ok || !errors.Is(cause, stop) {
					t.Fatal("missing callback panic")
				}
			} else if value != nil || !errors.Is(err, tc.want) {
				t.Fatal("unexpected interruption")
			}
			fixture.wantNoLink(t, mocks.FirstDigest)
			fixture.wantNoAccount(t)
			wantConnections(t, fixture.pool)
		})
	}
}

func TestShouldReportFailedCommit(t *testing.T) {
	fixture := newRegistrationFixture(t)
	var duplicate error

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := fixture.insertFirstVerification(fixture.ctx, transaction); err != nil {
			return err
		}
		duplicate = transaction.InsertVerification(fixture.ctx, mocks.RegistrationEmail, mocks.FirstDigest, fixture.now, fixture.now.Add(mocks.LinkLifetime))
		return nil
	})

	if !testlocks.HasCode(duplicate, mocks.DuplicateKey) || !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatalf("insert: %v, commit: %v", duplicate, err)
	}
	fixture.wantNoLink(t, mocks.FirstDigest)
}
