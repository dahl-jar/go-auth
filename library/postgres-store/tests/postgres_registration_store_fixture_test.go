package postgresstoretests

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	attemptLimit = 3
	longName     = 51
)

type (
	registrationFixture struct {
		ctx    context.Context
		pool   *pgxpool.Pool
		store  verification.Store
		now    time.Time
		sealer *opaquetoken.Sealer
	}
	account struct {
		name, email, hash         string
		created                   time.Time
		verified, deleted, notice *time.Time
		version                   int
	}
	link struct {
		email           string
		issued, expires time.Time
		attempts        int
	}
	rowReader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
)

func newRegistrationFixture(t *testing.T) registrationFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	t.Cleanup(cancel)
	key := make([]byte, opaquetoken.SealKeyBytes)
	_, err := rand.Read(key)
	check(t, err)
	sealer, err := opaquetoken.NewSealer([][]byte{key})
	check(t, err)
	return registrationFixture{ctx, pool, postgresstore.NewRegistrationStore(pool), mocks.RegistrationTime(), sealer}
}

func verifiedAccount() account {
	issuedAt := mocks.RegistrationTime()
	return account{name: mocks.RegistrationUser, email: mocks.RegistrationEmail, hash: mocks.FirstHash, created: issuedAt, verified: &issuedAt}
}

func (fixture registrationFixture) seed(t *testing.T, database rowReader, user account) int64 {
	t.Helper()
	var userID int64
	row := database.QueryRow(fixture.ctx, mocks.SeedRegistrationUser, user.name, user.email, user.hash, user.created, user.verified, user.deleted, user.notice, user.version)
	err := row.Scan(&userID)
	check(t, err)
	return userID
}

func (fixture registrationFixture) read(userID int64) (account, error) {
	var user account
	row := fixture.pool.QueryRow(fixture.ctx, mocks.ReadRegistrationUser, userID)
	err := row.Scan(&user.name, &user.email, &user.hash, &user.created, &user.verified, &user.deleted, &user.notice, &user.version)
	return user, err
}

func (fixture registrationFixture) wantUser(t *testing.T, userID int64, expected account) {
	t.Helper()
	user, err := fixture.read(userID)
	check(t, err)
	if user.name != expected.name || user.email != expected.email || user.hash != expected.hash || !user.created.Equal(expected.created) || user.version != expected.version {
		t.Fatal("unexpected account credentials or creation time")
	}
	if !sameTime(user.verified, expected.verified) || !sameTime(user.deleted, expected.deleted) || !sameTime(user.notice, expected.notice) {
		t.Fatal("unexpected account timestamps")
	}
}

func (fixture registrationFixture) wantNoAccount(t *testing.T) {
	t.Helper()
	var exists bool
	row := fixture.pool.QueryRow(fixture.ctx, mocks.HasRegistrationUser, mocks.RegistrationEmail)
	err := row.Scan(&exists)
	check(t, err)
	if exists {
		t.Fatal("unexpected registration account")
	}
}

func requireMissingEmail(ctx context.Context, transaction registration.Tx, email string) error {
	user, err := transaction.LockEmail(ctx, email)
	if user != nil {
		return errors.New("unexpected email owner")
	}
	return err
}

func (fixture registrationFixture) execute(t *testing.T, query string, arguments ...any) {
	t.Helper()
	_, err := fixture.pool.Exec(fixture.ctx, query, arguments...)
	check(t, err)
}

func (fixture registrationFixture) blocker(t *testing.T) pgx.Tx {
	t.Helper()
	transaction, err := fixture.pool.Begin(fixture.ctx)
	check(t, err)
	return transaction
}

func wantConnections(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	defer cancel()
	for range mocks.Contenders {
		connection, err := pool.Acquire(ctx)
		check(t, err)
		defer connection.Release()
	}
}

func waitForWriter(ctx context.Context, transaction pgx.Tx, kind string, count int, done <-chan struct{}) error {
	for {
		select {
		case <-done:
			return errors.New("writer ended before blocking")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var waiting bool
		row := transaction.QueryRow(ctx, mocks.WaitingRegistrationWriter, kind, count)
		err := row.Scan(&waiting)
		if err != nil || waiting {
			return err
		}
	}
}

func (fixture registrationFixture) startWriter(t *testing.T, blocker pgx.Tx, kind string, count int, work func(context.Context, registration.Tx) error) (func() error, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(fixture.ctx)
	result := make(chan error, 1)
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		result <- fixture.store.InTransaction(ctx, func(transaction registration.Tx) error { return work(ctx, transaction) })
	}()
	waitError := waitForWriter(ctx, blocker, kind, count, done)
	return func() error {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}, waitError
}

func (fixture registrationFixture) limitWait(t *testing.T) {
	t.Helper()
	connection, err := fixture.pool.Acquire(fixture.ctx)
	check(t, err)
	defer connection.Release()
	_, err = connection.Exec(fixture.ctx, mocks.LimitRegistrationWait)
	check(t, err)
}

func (fixture registrationFixture) pendingLink(t *testing.T) (link, postgresstoretest.OutboxRow) {
	t.Helper()
	verificationLink := issuedLink(mocks.RegistrationEmail, fixture.now)
	fixture.addLink(t, mocks.FirstDigest, verificationLink)
	return verificationLink, fixture.queue(t, outbox.KindEmailVerification, verificationLink.email, false)
}

func (fixture registrationFixture) probeLock(query string, key any) error {
	_, err := fixture.pool.Exec(fixture.ctx, query, key)
	return err
}

func wantLocked(t *testing.T, err error) {
	t.Helper()
	if !hasCode(err, mocks.LockUnavailable) {
		t.Fatal("expected row lock")
	}
}

func (fixture registrationFixture) requireLockedOwner(transaction registration.Tx, email string, userID int64) (*registration.StoredUser, error) {
	owner, err := transaction.LockEmail(fixture.ctx, email)
	if err != nil {
		return nil, err
	}
	if owner == nil || owner.ID != userID {
		return nil, errors.New("missing locked owner")
	}
	return owner, nil
}

func (fixture registrationFixture) holdEmail(t *testing.T) pgx.Tx {
	t.Helper()
	config := fixture.pool.Config()
	connection, err := pgx.ConnectConfig(fixture.ctx, config.ConnConfig)
	check(t, err)
	t.Cleanup(func() { check(t, connection.Close(fixture.ctx)) })
	blocker, err := connection.Begin(fixture.ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, fixture.ctx, blocker) })
	_, err = blocker.Exec(fixture.ctx, mocks.HoldRegistrationEmail, mocks.RegistrationEmail)
	check(t, err)
	return blocker
}

func (fixture registrationFixture) seedOwner(t *testing.T, state string) (account, int64) {
	t.Helper()
	user := verifiedAccount()
	switch state {
	case "deleted":
		user.deleted = new(fixture.now.Add(mocks.LinkInterval))
	case "unverified":
		user.verified = nil
	}
	return user, fixture.seed(t, fixture.pool, user)
}

func (fixture registrationFixture) seedCompetingUser(t *testing.T, blocker pgx.Tx) account {
	t.Helper()
	user := verifiedAccount()
	user.name, user.email = mocks.OtherUser, mocks.OtherEmail
	fixture.seed(t, blocker, user)
	return user
}

func (fixture registrationFixture) seedDeletedOwner(t *testing.T) (account, int64) {
	t.Helper()
	user := verifiedAccount()
	user.deleted = new(fixture.now.Add(mocks.LinkInterval))
	user.notice = &fixture.now
	return user, fixture.seed(t, fixture.pool, user)
}

func (fixture registrationFixture) noticeMessage(user account, issuedAt time.Time) mailRow {
	want := fixture.mail(outbox.KindSignupAttempt, user.email)
	want.CreatedAt, want.NextAttemptAt, want.ExpiresAt = issuedAt, issuedAt, issuedAt.Add(mocks.LinkLifetime)
	return want
}

func (fixture registrationFixture) rejectedToken(t *testing.T, constraint string) []byte {
	t.Helper()
	sealed := []byte{}
	if constraint == mocks.RejectMailConstraint {
		fixture.execute(t, mocks.RejectRegistrationMail)
		sealed = fixture.mail(outbox.KindEmailVerification, mocks.RegistrationEmail).SealedToken
	}
	return sealed
}

func (fixture registrationFixture) seedVerificationMail(t *testing.T) (link, mailRow, mailRow) {
	t.Helper()
	fixture.now = postgresstoretest.DatabaseNow(t, fixture.pool)
	other := issuedLink(mocks.OtherEmail, fixture.now)
	fixture.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, fixture.now))
	fixture.addLink(t, mocks.NextDigest, issuedLink(mocks.RegistrationEmail, fixture.now.Add(mocks.LinkInterval)))
	fixture.addLink(t, mocks.OtherDigest, other)
	fixture.queue(t, outbox.KindEmailVerification, mocks.RegistrationEmail, false)
	fixture.queue(t, outbox.KindEmailVerification, mocks.RegistrationEmail, true)
	notice := fixture.queue(t, outbox.KindSignupAttempt, mocks.RegistrationEmail, false)
	mail := fixture.queue(t, outbox.KindEmailVerification, other.email, false)
	return other, notice, mail
}

func (fixture registrationFixture) closedPool(t *testing.T) error {
	t.Helper()
	fixture.pool.Close()
	_, closed := fixture.pool.Acquire(fixture.ctx)
	if closed == nil {
		t.Fatal("closed pool accepted a connection")
	}
	return closed
}
