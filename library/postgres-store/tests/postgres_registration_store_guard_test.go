package postgresstoretests

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
)

func TestShouldRejectUninitializedRegistrationStore(t *testing.T) {
	for _, store := range []*postgresstore.RegistrationStore{nil, {}, postgresstore.NewRegistrationStore(nil)} {
		for _, ctx := range []context.Context{t.Context(), canceled(t.Context())} {
			t.Run("should not mark attempts", func(t *testing.T) {
				digest := mocks.FirstDigest

				verificationLink, err := store.MarkAttempt(ctx, digest, attemptLimit)

				if verificationLink != nil {
					t.Fatal("failed store returned a verification")
				}
				wantUninitialized(t, err)
			})
			t.Run("should not check usernames", func(t *testing.T) {
				username := mocks.RegistrationUser

				taken, err := store.UsernameTaken(ctx, username)

				if taken {
					t.Fatal("failed store returned a reservation")
				}
				wantUninitialized(t, err)
			})
			t.Run("should not run work", func(t *testing.T) {
				calls := 0

				err := store.InTransaction(ctx, func(registration.Tx) error { calls++; return nil })

				if calls != 0 {
					t.Fatal("failed store ran work")
				}
				wantUninitialized(t, err)
			})
			t.Run("should not purge links", func(t *testing.T) {
				cutoff := mocks.RegistrationTime()

				count, err := store.DeleteExpiredVerifications(ctx, cutoff, 1)

				if count != 0 {
					t.Fatal("failed store returned a deletion count")
				}
				wantUninitialized(t, err)
			})
		}
	}
}

func TestShouldSkipCanceledWork(t *testing.T) {
	fixture := newRegistrationFixture(t)
	store := fixture.store
	for _, reason := range []string{"cancellation", "closed pool"} {
		t.Run("should reject work on "+reason, func(t *testing.T) {
			ctx := canceled(fixture.ctx)
			expected := context.Canceled
			if reason == "closed pool" {
				ctx = fixture.ctx
				expected = fixture.closedPool(t)
			}
			t.Run("should not mark attempts", func(t *testing.T) {
				digest := mocks.FirstDigest

				verificationLink, err := store.MarkAttempt(ctx, digest, attemptLimit)

				if verificationLink != nil {
					t.Fatal("failed store returned a verification")
				}
				if !errors.Is(err, expected) {
					t.Fatalf("expected %v, got %v", expected, err)
				}
			})
			t.Run("should not check usernames", func(t *testing.T) {
				username := mocks.RegistrationUser

				taken, err := store.UsernameTaken(ctx, username)

				if taken {
					t.Fatal("failed store returned a reservation")
				}
				if !errors.Is(err, expected) {
					t.Fatalf("expected %v, got %v", expected, err)
				}
			})
			t.Run("should not run work", func(t *testing.T) {
				calls := 0

				err := store.InTransaction(ctx, func(registration.Tx) error { calls++; return nil })

				if calls != 0 {
					t.Fatal("failed store ran work")
				}
				if !errors.Is(err, expected) {
					t.Fatalf("expected %v, got %v", expected, err)
				}
			})
			t.Run("should not purge links", func(t *testing.T) {
				cutoff := mocks.RegistrationTime()

				count, err := store.DeleteExpiredVerifications(ctx, cutoff, 1)

				if count != 0 {
					t.Fatal("failed store returned a deletion count")
				}
				if !errors.Is(err, expected) {
					t.Fatalf("expected %v, got %v", expected, err)
				}
			})
		})
	}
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

	if !hasCode(duplicate, mocks.DuplicateKey) || !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatalf("insert: %v, commit: %v", duplicate, err)
	}
	fixture.wantNoLink(t, mocks.FirstDigest)
}
