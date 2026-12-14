package postgresstoretests

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func issuedLink(email string, issuedAt time.Time) link {
	return link{email: email, issued: issuedAt, expires: issuedAt.Add(mocks.LinkLifetime)}
}

func (fixture registrationFixture) addLink(t *testing.T, digest string, verificationLink link) {
	t.Helper()
	fixture.execute(t, mocks.SeedVerificationToken, verificationLink.email, digest, verificationLink.issued, verificationLink.expires)
}

func (fixture registrationFixture) readLink(digest string) (link, error) {
	var verificationLink link
	row := fixture.pool.QueryRow(fixture.ctx, mocks.ReadVerificationToken, digest)
	err := row.Scan(&verificationLink.email, &verificationLink.issued, &verificationLink.expires, &verificationLink.attempts)
	return verificationLink, err
}

func (fixture registrationFixture) wantLink(t *testing.T, digest string, expected link) {
	t.Helper()
	verificationLink, err := fixture.readLink(digest)
	check(t, err)
	if verificationLink.email != expected.email || !verificationLink.issued.Equal(expected.issued) || !verificationLink.expires.Equal(expected.expires) || verificationLink.attempts != expected.attempts {
		t.Fatal("unexpected verification state")
	}
}

func (fixture registrationFixture) wantNoLink(t *testing.T, digest string) {
	t.Helper()
	_, err := fixture.readLink(digest)
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("expected no verification token")
	}
}

func registrationMessage(row postgresstoretest.OutboxRow) outbox.Message {
	return outbox.Message{Kind: row.Kind, Recipient: row.Recipient, ExpiresAt: row.ExpiresAt}
}

func (fixture registrationFixture) mail(kind, email string) postgresstoretest.OutboxRow {
	row := postgresstoretest.OutboxRow{Kind: kind, Recipient: email, CreatedAt: fixture.now, NextAttemptAt: fixture.now, ExpiresAt: fixture.now.Add(mocks.LinkLifetime)}
	if kind == outbox.KindEmailVerification {
		message := registrationMessage(row)
		row.SealedToken = fixture.sealer.Seal(mocks.RawLink, message.TokenBinding())
	}
	return row
}

func (fixture registrationFixture) queue(t *testing.T, kind, email string, leased bool) postgresstoretest.OutboxRow {
	t.Helper()
	row := fixture.mail(kind, email)
	if leased {
		row.AttemptCount = 1
		row.NextAttemptAt = fixture.now.Add(mocks.LinkInterval)
	}
	row.ID = postgresstoretest.InsertOutboxRow(t, fixture.pool, row)
	return row
}

func (fixture registrationFixture) wantOneMessage(t *testing.T, want postgresstoretest.OutboxRow) {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, fixture.pool)
	if len(rows) != 1 {
		t.Fatalf("got %d messages, want one", len(rows))
	}
	storedMessage := rows[0]
	if storedMessage.ID <= 0 || (want.ID != 0 && storedMessage.ID != want.ID) || storedMessage.Kind != want.Kind || storedMessage.Recipient != want.Recipient || storedMessage.AttemptCount != 0 || !sameTimes(storedMessage, want) {
		t.Fatal("unexpected registration message")
	}
	fixture.wantPayload(t, storedMessage, want)
}

func (fixture registrationFixture) wantPayload(t *testing.T, storedMessage, want postgresstoretest.OutboxRow) {
	t.Helper()
	if (storedMessage.SealedToken == nil) != (want.SealedToken == nil) || !bytes.Equal(storedMessage.SealedToken, want.SealedToken) {
		t.Fatal("unexpected sealed token")
	}
	if storedMessage.Kind != outbox.KindEmailVerification {
		return
	}
	message := registrationMessage(storedMessage)
	rawLink, err := fixture.sealer.Open(storedMessage.SealedToken, message.TokenBinding())
	check(t, err)
	if rawLink != mocks.RawLink {
		t.Fatal("unexpected verification link")
	}
}

func (fixture registrationFixture) insertFirstVerification(ctx context.Context, transaction registration.Tx) error {
	if err := requireMissingEmail(ctx, transaction, mocks.RegistrationEmail); err != nil {
		return err
	}
	return transaction.InsertVerification(ctx, mocks.RegistrationEmail, mocks.FirstDigest, fixture.now, fixture.now.Add(mocks.LinkLifetime))
}

func requireVerification(ctx context.Context, transaction registration.Tx, email string) (*registration.StoredVerification, error) {
	if err := requireMissingEmail(ctx, transaction, email); err != nil {
		return nil, err
	}
	locked, err := transaction.LockVerification(ctx, mocks.FirstDigest)
	if err != nil {
		return nil, err
	}
	if locked == nil || locked.Email != email {
		return nil, errors.New("missing verification")
	}
	return locked, nil
}

func wantConstraint(t *testing.T, err error, name string) {
	t.Helper()
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || postgresError.Code != mocks.CheckViolation || postgresError.ConstraintName != name {
		t.Fatalf("expected violation of %s, got %v", name, err)
	}
}

func (fixture registrationFixture) mark(t *testing.T, count int) {
	t.Helper()
	for range count {
		verificationLink, err := fixture.store.MarkAttempt(fixture.ctx, mocks.FirstDigest, attemptLimit)
		check(t, err)
		if verificationLink == nil {
			t.Fatal("missing attempt")
		}
	}
}

func wantVerification(t *testing.T, storedVerification *registration.StoredVerification, want link) {
	t.Helper()
	if storedVerification == nil || storedVerification.Email != want.email || !utc(storedVerification.ExpiresAt, want.expires) || storedVerification.Attempts != want.attempts {
		t.Fatalf("unexpected verification: %+v", storedVerification)
	}
}

func wantMissingRow(t *testing.T, err error) {
	t.Helper()
	_, driver := errors.AsType[*pgconn.PgError](err)
	if err == nil || err.Error() != "registration: locked row missing" || driver || errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("expected locked row missing without driver error")
	}
}

func runInterruptedTransaction(ctx context.Context, store verification.Store, work func(registration.Tx) error) (panicked any, err error) {
	defer func() { panicked = recover() }()
	return nil, store.InTransaction(ctx, work)
}

func (fixture registrationFixture) requireOnlyOldestLink(t *testing.T) {
	t.Helper()
	fixture.expiredLinks(t)
	blocker := fixture.lockOldest(t)
	previous, err := fixture.store.DeleteExpiredVerifications(fixture.ctx, fixture.now, 2)
	wantPurge(t, previous, err, 2)
	check(t, blocker.Rollback(fixture.ctx))
}

func wantPurge(t *testing.T, count int64, err error, want int64) {
	t.Helper()
	check(t, err)
	if count != want {
		t.Fatalf("deleted %d links, want %d", count, want)
	}
}

func (fixture registrationFixture) expiredLinks(t *testing.T) []link {
	t.Helper()
	digests := []string{mocks.FirstDigest, mocks.NextDigest, mocks.ThirdDigest}
	links := make([]link, len(digests))
	for i, digest := range digests {
		expiry := fixture.now.Add(-time.Duration(len(digests)-i) * mocks.LinkInterval)
		links[i] = issuedLink(mocks.RegistrationEmail, expiry.Add(-mocks.LinkLifetime))
		fixture.addLink(t, digest, links[i])
	}
	return links
}

func (fixture registrationFixture) lockOldest(t *testing.T) pgx.Tx {
	t.Helper()
	blocker := fixture.blocker(t)
	t.Cleanup(func() { rollback(t, fixture.ctx, blocker) })
	_, err := blocker.Exec(fixture.ctx, mocks.ProbeVerificationToken, mocks.FirstDigest)
	check(t, err)
	fixture.limitWait(t)
	return blocker
}

type attemptCase struct {
	expired, unknown, owner, deleted, other bool
	name                                    string
	prior, want, limit                      int
}

func (fixture registrationFixture) seedAttempt(t *testing.T, tc attemptCase) (link, string, int) {
	t.Helper()
	if tc.owner {
		user := verifiedAccount()
		if tc.deleted {
			user.deleted = new(fixture.now.Add(mocks.LinkInterval))
		}
		fixture.seed(t, fixture.pool, user)
	}
	issuedAt := fixture.now
	if tc.expired {
		issuedAt = issuedAt.Add(-mocks.LinkLifetime - mocks.LinkInterval)
	}
	verificationLink := issuedLink(mocks.RegistrationEmail, issuedAt)
	fixture.addLink(t, mocks.FirstDigest, verificationLink)
	if tc.other {
		fixture.addLink(t, mocks.NextDigest, verificationLink)
	}
	fixture.mark(t, tc.prior)
	digest := mocks.FirstDigest
	if tc.unknown {
		digest = mocks.UnknownDigest
	}
	limit := cmp.Or(tc.limit, attemptLimit)
	return verificationLink, digest, limit
}

func (fixture registrationFixture) wantAttempt(t *testing.T, tc attemptCase, verificationLink link, storedVerification *registration.StoredVerification) {
	t.Helper()
	if tc.unknown || tc.owner {
		if storedVerification != nil {
			t.Fatal("unexpected verification for ineligible digest")
		}
	} else {
		verificationLink.attempts = tc.want
		wantVerification(t, storedVerification, verificationLink)
	}
	fixture.wantLink(t, mocks.FirstDigest, verificationLink)
	if tc.other {
		fixture.wantLink(t, mocks.NextDigest, issuedLink(verificationLink.email, verificationLink.issued))
	}
}

func (fixture registrationFixture) seedLatest(t *testing.T, present bool) time.Time {
	t.Helper()
	latest := fixture.now.Add(mocks.LinkInterval)
	fixture.addLink(t, mocks.OtherDigest, issuedLink(mocks.OtherEmail, latest.Add(mocks.LinkInterval)))
	if present {
		fixture.addLink(t, mocks.NextDigest, issuedLink(mocks.RegistrationEmail, latest))
		fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, fixture.now))
	}
	return latest
}

func (fixture registrationFixture) attemptedLink(t *testing.T) link {
	t.Helper()
	verificationLink := issuedLink(mocks.RegistrationEmail, fixture.now)
	fixture.addLink(t, mocks.FirstDigest, verificationLink)
	fixture.mark(t, 2)
	verificationLink.attempts = 2
	return verificationLink
}

func wantLockedVerification(t *testing.T, digest string, storedVerification *registration.StoredVerification, verificationLink link, lockError error) {
	t.Helper()
	if digest == mocks.UnknownDigest {
		if storedVerification != nil {
			t.Fatal("unknown digest returned a link")
		}
		return
	}
	wantVerification(t, storedVerification, verificationLink)
	wantLocked(t, lockError)
}
