package postgresstoretests

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/library/outbox"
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
				if !hasCode(second, mocks.LockUnavailable) {
					t.Fatal("expected email lock timeout")
				}
			} else {
				check(t, second)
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
		joins[i], err = fixture.startWriter(t, blocker, mocks.Advisory, i+1, func(ctx context.Context, transaction registration.Tx) error {
			owner, err := transaction.LockEmail(ctx, mocks.RegistrationEmail)
			owners[i] = owner
			return err
		})
		if err != nil {
			break
		}
	}
	if err == nil {
		userID = fixture.seed(t, blocker, verifiedAccount())
		err = blocker.Commit(fixture.ctx)
	}
	if err == nil {
		for i, join := range joins {
			results[i] = join()
		}
	}

	check(t, err)
	for i, result := range results {
		check(t, result)
		if owners[i] == nil || owners[i].ID != userID || owners[i].Deleted {
			t.Fatalf("writer %d missed committed owner", i)
		}
	}
}

func TestShouldReservePublicNames(t *testing.T) {
	for _, state := range []string{"active", "deleted", "unverified"} {
		t.Run("should reserve the name when the user is "+state, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			user, userID := fixture.seedOwner(t, state)
			for _, name := range []string{strings.ToUpper(user.name), mocks.FreeName} {
				t.Run("should check "+name, func(t *testing.T) {
					var taken bool

					err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
						if _, err := fixture.requireLockedOwner(transaction, user.email, userID); err != nil {
							return err
						}
						fixture.limitWait(t)
						var readError error
						taken, readError = fixture.store.UsernameTaken(fixture.ctx, name)
						return readError
					})

					check(t, err)
					if taken != (name != mocks.FreeName) {
						t.Fatal("unexpected username reservation")
					}
				})
			}
		})
	}
}

func TestShouldMapConcurrentClaims(t *testing.T) {
	fixture := newRegistrationFixture(t)
	verificationLink, mail := fixture.pendingLink(t)
	blocker := fixture.blocker(t)
	defer rollback(t, fixture.ctx, blocker)
	user := fixture.seedCompetingUser(t, blocker)

	join, err := fixture.startWriter(t, blocker, "transactionid", 1, func(ctx context.Context, transaction registration.Tx) error {
		if _, err := requireVerification(ctx, transaction, verificationLink.email); err != nil {
			return err
		}
		_, err := transaction.CreateUser(ctx, strings.ToUpper(user.name), verificationLink.email, user.hash, fixture.now)
		return err
	})
	if err == nil {
		err = blocker.Commit(fixture.ctx)
	}
	var claimError error
	if err == nil {
		claimError = join()
	}

	check(t, err)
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
			user := verifiedAccount()
			original := fixture.seed(t, fixture.pool, user)
			var userID int64

			err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
				var createError error
				userID, createError = transaction.CreateUser(fixture.ctx, tc.username, tc.email, user.hash, fixture.now)
				return createError
			})

			if userID != 0 {
				t.Fatal("failed insert returned a user ID")
			}
			if tc.conflict {
				if !errors.Is(err, registration.ErrInvalidToken) {
					t.Fatalf("unexpected email conflict: %v", err)
				}
			} else if !hasCode(err, mocks.ValueTooLong) {
				t.Fatalf("unexpected length error: %v", err)
			}
			fixture.wantUser(t, original, user)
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

	check(t, err)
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
		owner, err = transaction.LockEmail(fixture.ctx, user.email)
		if err == nil {
			lockError = fixture.probeLock(mocks.ProbeUser, userID)
		}
		return err
	})

	check(t, err)
	if owner == nil || owner.ID != userID {
		t.Fatal("missing locked owner")
	}
	if !owner.Deleted || owner.NoticeAt == nil || !utc(*owner.NoticeAt, fixture.now) {
		t.Fatal("unexpected deleted owner")
	}
	wantLocked(t, lockError)
}

func TestShouldRecordNotice(t *testing.T) {
	fixture := newRegistrationFixture(t)
	user := verifiedAccount()
	userID := fixture.seed(t, fixture.pool, user)
	issuedAt := fixture.now.Add(mocks.LinkInterval)
	want := fixture.noticeMessage(user, issuedAt)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if _, err := fixture.requireLockedOwner(transaction, user.email, userID); err != nil {
			return err
		}
		if err := transaction.MarkNotice(fixture.ctx, userID, issuedAt); err != nil {
			return err
		}
		return transaction.Enqueue(fixture.ctx, registrationMessage(want), nil, issuedAt)
	})

	check(t, err)
	user.notice = &issuedAt
	fixture.wantUser(t, userID, user)
	fixture.wantOneMessage(t, want)
}

func TestShouldKeepBothLinks(t *testing.T) {
	fixture := newRegistrationFixture(t)
	first, mail := fixture.pendingLink(t)
	next := issuedLink(first.email, fixture.now.Add(mocks.LinkInterval))

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		if err := requireMissingEmail(fixture.ctx, transaction, next.email); err != nil {
			return err
		}
		return transaction.InsertVerification(fixture.ctx, next.email, mocks.NextDigest, next.issued, next.expires)
	})

	check(t, err)
	fixture.wantLink(t, mocks.FirstDigest, first)
	fixture.wantLink(t, mocks.NextDigest, next)
	fixture.wantOneMessage(t, mail)
}

func TestShouldRejectInvalidLinks(t *testing.T) {
	t.Run("should reject a link that expires at issuance", func(t *testing.T) {
		fixture := newRegistrationFixture(t)
		verificationLink := issuedLink(mocks.RegistrationEmail, fixture.now)
		verificationLink.expires = verificationLink.issued

		err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
			if err := requireMissingEmail(fixture.ctx, transaction, verificationLink.email); err != nil {
				return err
			}
			return transaction.InsertVerification(fixture.ctx, verificationLink.email, mocks.FirstDigest, verificationLink.issued, verificationLink.expires)
		})

		wantConstraint(t, err, mocks.IntervalCheck)
		fixture.wantNoLink(t, mocks.FirstDigest)
	})
	t.Run("should reject a duplicate digest", func(t *testing.T) {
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

		if !hasCode(err, mocks.DuplicateKey) {
			t.Fatalf("unexpected duplicate result: %v", err)
		}
		fixture.wantLink(t, mocks.FirstDigest, first)
	})
}

func TestShouldRollbackRejectedMail(t *testing.T) {
	for _, constraint := range []string{mocks.RejectMailConstraint, mocks.SealedCheck} {
		t.Run("should roll back registration when mail violates "+constraint, func(t *testing.T) {
			fixture := newRegistrationFixture(t)
			sealed := fixture.rejectedToken(t, constraint)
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

			wantConstraint(t, err, constraint)
			fixture.wantNoLink(t, mocks.FirstDigest)
			outboxFixture{pool: fixture.pool}.wantRows(t)
			fixture.wantNoAccount(t)
		})
	}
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
					lockError = fixture.probeLock(mocks.ProbeVerificationToken, digest)
				}
				return err
			})

			check(t, err)
			wantLockedVerification(t, digest, locked, verificationLink, lockError)
		})
	}
}

func TestShouldRecheckDigestAfterWaiting(t *testing.T) {
	fixture := newRegistrationFixture(t)
	fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, fixture.now))
	blocker := fixture.blocker(t)
	defer rollback(t, fixture.ctx, blocker)
	_, setupError := blocker.Exec(fixture.ctx, mocks.HoldRegistrationEmail, mocks.RegistrationEmail)
	check(t, setupError)
	var locked *registration.StoredVerification

	join, err := fixture.startWriter(t, blocker, mocks.Advisory, 1, func(ctx context.Context, transaction registration.Tx) error {
		if err := requireMissingEmail(ctx, transaction, mocks.RegistrationEmail); err != nil {
			return err
		}
		var lockError error
		locked, lockError = transaction.LockVerification(ctx, mocks.FirstDigest)
		return lockError
	})
	if err == nil {
		_, err = blocker.Exec(fixture.ctx, mocks.DeleteVerificationToken, mocks.FirstDigest)
	}
	if err == nil {
		err = blocker.Commit(fixture.ctx)
	}
	if err == nil {
		err = join()
	}

	check(t, err)
	if locked != nil {
		t.Fatal("deleted digest remained visible")
	}
}

func TestShouldCreateVerifiedUser(t *testing.T) {
	fixture := newRegistrationFixture(t)
	fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, fixture.now))
	var userID int64

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction, mocks.RegistrationEmail)
		if err != nil {
			return err
		}
		userID, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	check(t, err)
	if userID <= 0 {
		t.Fatal("missing generated user ID")
	}
	fixture.wantUser(t, userID, verifiedAccount())
}

func TestShouldClearVerificationMail(t *testing.T) {
	fixture := newRegistrationFixture(t)
	other, notice, mail := fixture.seedVerificationMail(t)

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction, mocks.RegistrationEmail)
		if err != nil {
			return err
		}
		_, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	check(t, err)
	fixture.wantNoLink(t, mocks.FirstDigest)
	fixture.wantNoLink(t, mocks.NextDigest)
	fixture.wantLink(t, mocks.OtherDigest, other)
	outboxFixture{pool: fixture.pool}.wantRows(t, notice, mail)
}

func TestShouldRollbackBlockedCreation(t *testing.T) {
	fixture := newRegistrationFixture(t)
	verificationLink, mail := fixture.pendingLink(t)
	fixture.execute(t, mocks.BlockRegistrationMailDelete)
	fixture.execute(t, mocks.RetainRegistrationMail, mail.ID)
	var userID int64

	err := fixture.store.InTransaction(fixture.ctx, func(transaction registration.Tx) error {
		locked, err := requireVerification(fixture.ctx, transaction, mocks.RegistrationEmail)
		if err != nil {
			return err
		}
		userID, err = transaction.CreateUser(fixture.ctx, mocks.RegistrationUser, locked.Email, mocks.FirstHash, fixture.now)
		return err
	})

	if userID != 0 || !hasCode(err, mocks.ForeignKey) {
		t.Fatalf("blocked creation returned %d, %v", userID, err)
	}
	fixture.wantNoAccount(t)
	fixture.wantLink(t, mocks.FirstDigest, verificationLink)
	fixture.wantOneMessage(t, mail)
}
