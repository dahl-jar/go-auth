package registrationstoretests

import (
	"context"
	"errors"
	"strings"
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
)

func TestShouldSerializeAbsentEmails(t *testing.T) {
	for _, tc := range []struct {
		name, email string
		blocked     bool
	}{
		{"should block the same email", mocks.RegistrationEmail, true},
		{"should allow another email", mocks.OtherEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			stop := errors.New("rollback email lock")
			var firstOwner, secondOwner *registration.StoredUser
			var second error

			err := fixture.store.InTransaction(fixture.ctx, func(blocker registration.Tx) error {
				var lockError error
				firstOwner, lockError = blocker.LockEmail(fixture.ctx, mocks.RegistrationEmail)
				if lockError != nil {
					return lockError
				}
				fixture.limitWait(t)
				second = fixture.store.InTransaction(fixture.ctx, func(contender registration.Tx) error {
					secondOwner, lockError = contender.LockEmail(fixture.ctx, tc.email)
					return lockError
				})
				return stop
			})

			if firstOwner != nil || secondOwner != nil {
				t.Fatal("unexpected email owner")
			}
			if tc.blocked {
				if !testlocks.HasCode(second, mocks.LockUnavailable) {
					t.Fatal("expected email lock timeout")
				}
			} else {
				testlogs.Must(t, second)
			}
			if !errors.Is(err, stop) {
				t.Fatal("expected callback rollback")
			}
			fixture.wantNoAccount(t)
		})
	}
}

func TestShouldSeeCommittedOwner(t *testing.T) {
	fixture := newRegistrationFixture(t)
	blocker := fixture.holdEmail(t)
	var owners [2]*registration.StoredUser
	var joins [2]func() error
	var results [2]error
	var err error
	var userID int64

	for i := range joins {
		joins[i], err = fixture.startWriter(t, blocker, "advisory", i+1, func(ctx context.Context, transaction registration.Tx) error {
			owner, err := transaction.LockEmail(ctx, mocks.RegistrationEmail)
			owners[i] = owner
			return err
		})
		if err != nil {
			break
		}
	}
	if err == nil {
		userID = postgresstoretest.SeedAccount(t, fixture.ctx, blocker, postgresstoretest.VerifiedAccount())
		err = blocker.Commit(fixture.ctx)
	}
	if err == nil {
		for i, join := range joins {
			results[i] = join()
		}
	}

	testlogs.Must(t, err)
	for i, result := range results {
		testlogs.Must(t, result)
		if owners[i] == nil || owners[i].ID != userID || owners[i].Deleted {
			t.Fatalf("writer %d missed committed owner", i)
		}
	}
}

func TestShouldReservePublicNames(t *testing.T) {
	for _, tc := range []struct {
		name, state, lookup string
		taken               bool
	}{
		{"should reserve the name when the user is active", "active", strings.ToUpper(mocks.RegistrationUser), true},
		{"should allow a free name when the user is active", "active", "freeName", false},
		{"should reserve the name when the user is deleted", "deleted", strings.ToUpper(mocks.RegistrationUser), true},
		{"should reserve the name when the user is unverified", "unverified", strings.ToUpper(mocks.RegistrationUser), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			userID := fixture.seedOwner(t, tc.state)
			var taken bool

			err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
				if err := fixture.requireLockedOwner(transaction, userID); err != nil {
					return err
				}
				fixture.limitWait(t)
				var readError error
				taken, readError = fixture.store.UsernameTaken(fixture.ctx, tc.lookup)
				return readError
			})

			testlogs.Must(t, err)
			if taken != tc.taken {
				t.Fatal("unexpected username reservation")
			}
		})
	}
}

func TestShouldMapConcurrentClaims(t *testing.T) {
	fixture := newRegistrationFixture(t)
	verificationLink, mail := fixture.pendingLink(t)
	blocker := fixture.blocker(t)
	defer postgresstoretest.Rollback(t, fixture.ctx, blocker)
	user := fixture.seedCompetingUser(t, blocker)

	join, err := fixture.startWriter(t, blocker, "transactionid", 1, func(ctx context.Context, transaction registration.Tx) error {
		if _, err := requireVerification(ctx, transaction); err != nil {
			return err
		}
		_, err := transaction.CreateUser(ctx, strings.ToUpper(user.Name), verificationLink.email, user.Hash, fixture.now)
		return err
	})
	if err == nil {
		err = blocker.Commit(fixture.ctx)
	}
	var claimError error
	if err == nil {
		claimError = join()
	}

	testlogs.Must(t, err)
	if !errors.Is(claimError, registration.ErrUsernameTaken) {
		t.Fatalf("unexpected claim result: %v", claimError)
	}
	fixture.wantLink(t, mocks.FirstDigest, verificationLink)
	fixture.wantOneMessage(t, mail)
	fixture.wantNoAccount(t)
}

func TestShouldPreserveEmailConflicts(t *testing.T) {
	for _, tc := range []struct {
		name, username, email string
		conflict              bool
	}{
		{"should reject a duplicate email as an invalid token", mocks.OtherUser, mocks.RegistrationEmail, true},
		{"should preserve the length error for a long username", strings.Repeat("a", longName), mocks.OtherEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			user := postgresstoretest.VerifiedAccount()
			original := postgresstoretest.SeedAccount(t, fixture.ctx, fixture.pool, user)
			var userID int64

			err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
				var createError error
				userID, createError = transaction.CreateUser(fixture.ctx, tc.username, tc.email, user.Hash, fixture.now)
				return createError
			})

			if userID != 0 {
				t.Fatal("failed insert returned a user ID")
			}
			if tc.conflict {
				if !errors.Is(err, registration.ErrInvalidToken) {
					t.Fatalf("unexpected email conflict: %v", err)
				}
			} else if !testlocks.HasCode(err, mocks.ValueTooLong) {
				t.Fatalf("unexpected length error: %v", err)
			}
			postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, original, user)
		})
	}
}

func TestShouldCommitRegistration(t *testing.T) {
	fixture := newRegistrationFixture(t)
	want := fixture.mail(outbox.KindEmailVerification, mocks.RegistrationEmail)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := requireMissingEmail(fixture.ctx, transaction, mocks.RegistrationEmail); err != nil {
			return err
		}
		if err := transaction.InsertVerification(fixture.ctx, mocks.RegistrationEmail, mocks.FirstDigest, fixture.now, fixture.now.Add(mocks.LinkLifetime)); err != nil {
			return err
		}
		return transaction.Enqueue(fixture.ctx, registrationMessage(want), want.SealedToken, fixture.now)
	})

	testlogs.Must(t, err)
	fixture.wantLink(t, mocks.FirstDigest, issuedLink(want.Recipient, fixture.now))
	fixture.wantOneMessage(t, want)
	fixture.wantNoAccount(t)
}

func TestShouldLockDeletedOwners(t *testing.T) {
	fixture := newRegistrationFixture(t)
	user, userID := fixture.seedDeletedOwner(t)
	var owner *registration.StoredUser
	var lockError error

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		var err error
		owner, err = transaction.LockEmail(fixture.ctx, user.Email)
		if err == nil {
			lockError = testlocks.Probe(fixture.ctx, fixture.pool, testlocks.ProbeUserLock, userID)
		}
		return err
	})

	testlogs.Must(t, err)
	if owner == nil || owner.ID != userID {
		t.Fatal("missing locked owner")
	}
	if !owner.Deleted || owner.NoticeAt == nil || !postgresstoretest.UTC(*owner.NoticeAt, fixture.now) {
		t.Fatal("unexpected deleted owner")
	}
	postgresstoretest.WantLocked(t, lockError)
}

func TestShouldRecordNotice(t *testing.T) {
	fixture := newRegistrationFixture(t)
	user := postgresstoretest.VerifiedAccount()
	userID := postgresstoretest.SeedAccount(t, fixture.ctx, fixture.pool, user)
	issuedAt := fixture.now.Add(mocks.LinkInterval)
	want := fixture.noticeMessage(user, issuedAt)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := fixture.requireLockedOwner(transaction, userID); err != nil {
			return err
		}
		if err := transaction.MarkNotice(fixture.ctx, userID, issuedAt); err != nil {
			return err
		}
		return transaction.Enqueue(fixture.ctx, registrationMessage(want), nil, issuedAt)
	})

	testlogs.Must(t, err)
	user.Notice = &issuedAt
	postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, userID, user)
	fixture.wantOneMessage(t, want)
}

func TestShouldRejectDuplicateDigest(t *testing.T) {
	fixture := newRegistrationFixture(t)
	first := issuedLink(mocks.RegistrationEmail, fixture.now)
	fixture.addLink(t, mocks.FirstDigest, first)
	duplicate := issuedLink(mocks.OtherEmail, fixture.now)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := requireMissingEmail(fixture.ctx, transaction, duplicate.email); err != nil {
			return err
		}
		return transaction.InsertVerification(fixture.ctx, duplicate.email, mocks.FirstDigest, duplicate.issued, duplicate.expires)
	})

	if !testlocks.HasCode(err, mocks.DuplicateKey) {
		t.Fatalf("unexpected duplicate result: %v", err)
	}
	fixture.wantLink(t, mocks.FirstDigest, first)
}

func TestShouldRollbackRejectedMail(t *testing.T) {
	fixture := newRegistrationFixture(t)
	sealed := fixture.rejectedToken(t)
	want := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: mocks.RegistrationEmail, ExpiresAt: fixture.now.Add(mocks.LinkLifetime)}

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := requireMissingEmail(fixture.ctx, transaction, mocks.RegistrationEmail); err != nil {
			return err
		}
		if err := transaction.InsertVerification(fixture.ctx, mocks.RegistrationEmail, mocks.FirstDigest, fixture.now, fixture.now.Add(mocks.LinkLifetime)); err != nil {
			return err
		}
		return transaction.Enqueue(fixture.ctx, want, sealed, fixture.now)
	})

	postgresstoretest.WantConstraint(t, err, testlocks.RejectOutboxConstraint)
	fixture.wantNoLink(t, mocks.FirstDigest)
	testrows.WantOutboxRows(t, fixture.pool)
	fixture.wantNoAccount(t)
}

func TestShouldLockVerificationState(t *testing.T) {
	for _, digest := range []string{mocks.FirstDigest, mocks.UnknownDigest} {
		t.Run("should lock only a matching link for digest "+digest, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			verificationLink := fixture.attemptedLink(t)
			var locked *registration.StoredVerification
			var lockError error

			err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
				if err := requireMissingEmail(fixture.ctx, transaction, verificationLink.email); err != nil {
					return err
				}
				var err error
				locked, err = transaction.LockVerification(fixture.ctx, digest)
				if err == nil && digest != mocks.UnknownDigest {
					lockError = testlocks.Probe(fixture.ctx, fixture.pool, mocks.ProbeVerificationToken, digest)
				}
				return err
			})

			testlogs.Must(t, err)
			wantLockedVerification(t, digest, locked, verificationLink, lockError)
		})
	}
}

func TestShouldCreateVerifiedUser(t *testing.T) {
	fixture := newRegistrationFixture(t)
	fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, fixture.now))
	var userID int64

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction)
		if err != nil {
			return err
		}
		userID, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	testlogs.Must(t, err)
	if userID <= 0 {
		t.Fatal("missing generated user ID")
	}
	postgresstoretest.WantAccount(t, fixture.ctx, fixture.pool, userID, postgresstoretest.VerifiedAccount())
}

func TestShouldClearVerificationMail(t *testing.T) {
	fixture := newRegistrationFixture(t)
	other, notice, mail := fixture.seedVerificationMail(t)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction)
		if err != nil {
			return err
		}
		_, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	testlogs.Must(t, err)
	fixture.wantNoLink(t, mocks.FirstDigest)
	fixture.wantNoLink(t, mocks.NextDigest)
	fixture.wantLink(t, mocks.OtherDigest, other)
	testrows.WantOutboxRows(t, fixture.pool, notice, mail)
}

func TestShouldRollbackBlockedCreation(t *testing.T) {
	fixture := newRegistrationFixture(t)
	verificationLink, mail := fixture.pendingLink(t)
	postgresstoretest.Execute(t, fixture.ctx, fixture.pool, mocks.BlockRegistrationMailDelete)
	postgresstoretest.Execute(t, fixture.ctx, fixture.pool, mocks.RetainRegistrationMail, mail.ID)
	var userID int64

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction)
		if err != nil {
			return err
		}
		userID, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	if userID != 0 || !testlocks.HasCode(err, mocks.ForeignKey) {
		t.Fatalf("blocked creation returned %d, %v", userID, err)
	}
	fixture.wantNoAccount(t)
	fixture.wantLink(t, mocks.FirstDigest, verificationLink)
	fixture.wantOneMessage(t, mail)
}
