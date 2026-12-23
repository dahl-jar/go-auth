package registrationstoretests

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const longName = 51

type (
	registrationFixture struct {
		ctx    context.Context
		pool   *pgxpool.Pool
		store  verification.Store
		now    time.Time
		sealer *opaquetoken.Sealer
	}
	link struct {
		email           string
		issued, expires time.Time
		attempts        int
	}
)

func newRegistrationFixture(t *testing.T) registrationFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	t.Cleanup(cancel)
	sealer := testsetup.NewRandomTokenSealer(t)
	return registrationFixture{ctx, pool, postgresstore.NewRegistrationStore(pool), mocks.RegistrationTime(), sealer}
}

func (fixture registrationFixture) wantNoAccount(t *testing.T) {
	t.Helper()
	var exists bool
	row := fixture.pool.QueryRow(fixture.ctx, mocks.HasRegistrationUser, mocks.RegistrationEmail)
	err := row.Scan(&exists)
	testlogs.Must(t, err)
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

func (fixture registrationFixture) blocker(t *testing.T) pgx.Tx {
	t.Helper()
	transaction, err := fixture.pool.Begin(fixture.ctx)
	testlogs.Must(t, err)
	return transaction
}

func wantConnections(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	defer cancel()
	for range mocks.Contenders {
		connection, err := pool.Acquire(ctx)
		testlogs.Must(t, err)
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
	started := testlocks.Start(t, fixture.ctx, func(ctx context.Context) error {
		return fixture.store.InTransaction(ctx, func(transaction registration.Tx) error { return work(ctx, transaction) })
	})
	waitError := waitForWriter(fixture.ctx, blocker, kind, count, started.Done)
	return func() error {
		select {
		case err := <-started.Result:
			return err
		case <-fixture.ctx.Done():
			return fixture.ctx.Err()
		}
	}, waitError
}

func (fixture registrationFixture) limitWait(t *testing.T) {
	t.Helper()
	connection, err := fixture.pool.Acquire(fixture.ctx)
	testlogs.Must(t, err)
	defer connection.Release()
	_, err = connection.Exec(fixture.ctx, mocks.LimitRegistrationWait)
	testlogs.Must(t, err)
}

func (fixture registrationFixture) pendingLink(t *testing.T) (link, postgresstoretest.OutboxRow) {
	t.Helper()
	verificationLink := issuedLink(mocks.RegistrationEmail, fixture.now)
	fixture.addLink(t, mocks.FirstDigest, verificationLink)
	return verificationLink, fixture.queue(t, outbox.KindEmailVerification, verificationLink.email, false)
}

func (fixture registrationFixture) requireLockedOwner(transaction registration.Tx, userID int64) error {
	owner, err := transaction.LockEmail(fixture.ctx, mocks.RegistrationEmail)
	if err != nil {
		return err
	}
	if owner == nil || owner.ID != userID {
		return errors.New("missing locked owner")
	}
	return nil
}

func (fixture registrationFixture) holdEmail(t *testing.T) pgx.Tx {
	t.Helper()
	config := fixture.pool.Config()
	connection, err := pgx.ConnectConfig(fixture.ctx, config.ConnConfig)
	testlogs.Must(t, err)
	t.Cleanup(func() { testlogs.Must(t, connection.Close(fixture.ctx)) })
	blocker, err := connection.Begin(fixture.ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { postgresstoretest.Rollback(t, fixture.ctx, blocker) })
	_, err = blocker.Exec(fixture.ctx, mocks.HoldRegistrationEmail, mocks.RegistrationEmail)
	testlogs.Must(t, err)
	return blocker
}

func (fixture registrationFixture) seedOwner(t *testing.T, state string) int64 {
	t.Helper()
	user := postgresstoretest.VerifiedAccount()
	switch state {
	case "deleted":
		user.Deleted = new(fixture.now.Add(mocks.LinkInterval))
	case "unverified":
		user.Verified = nil
	}
	return postgresstoretest.SeedAccount(t, fixture.ctx, fixture.pool, user)
}

func (fixture registrationFixture) seedCompetingUser(t *testing.T, blocker pgx.Tx) postgresstoretest.Account {
	t.Helper()
	user := postgresstoretest.VerifiedAccount()
	user.Name, user.Email = mocks.OtherUser, mocks.OtherEmail
	postgresstoretest.SeedAccount(t, fixture.ctx, blocker, user)
	return user
}

func (fixture registrationFixture) seedDeletedOwner(t *testing.T) (postgresstoretest.Account, int64) {
	t.Helper()
	user := postgresstoretest.VerifiedAccount()
	user.Deleted = new(fixture.now.Add(mocks.LinkInterval))
	user.Notice = &fixture.now
	return user, postgresstoretest.SeedAccount(t, fixture.ctx, fixture.pool, user)
}

func (fixture registrationFixture) noticeMessage(user postgresstoretest.Account, issuedAt time.Time) postgresstoretest.OutboxRow {
	want := fixture.mail(outbox.KindSignupAttempt, user.Email)
	want.CreatedAt, want.NextAttemptAt, want.ExpiresAt = issuedAt, issuedAt, issuedAt.Add(mocks.LinkLifetime)
	return want
}

func (fixture registrationFixture) rejectedToken(t *testing.T) []byte {
	t.Helper()
	postgresstoretest.Execute(t, fixture.ctx, fixture.pool, testlocks.RejectOutboxInsert)
	return fixture.mail(outbox.KindEmailVerification, mocks.RegistrationEmail).SealedToken
}

func (fixture registrationFixture) seedVerificationMail(t *testing.T) (link, postgresstoretest.OutboxRow, postgresstoretest.OutboxRow) {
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
