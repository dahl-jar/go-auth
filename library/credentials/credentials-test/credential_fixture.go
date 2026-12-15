package credentialstest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

type Fixture struct {
	Pool                  *pgxpool.Pool
	Store                 *Store
	SealKeys              [][]byte
	HashKey               []byte
	Reset                 reset.Config
	Change                change.Config
	Session               session.Config
	Sessions              *session.Service
	Clock                 *testsetup.Clock
	Logs                  bytes.Buffer
	Starts                atomic.Int64
	UserID, OtherID       int64
	Old, New              string
	Caller, Second, Other session.Grant
}

const (
	epoch            = "2026-12-15T12:00:00.123456789+01:00"
	OwnerName        = "user"
	OwnerEmail       = "user@example.com"
	OtherEmail       = "other@example.com"
	InitialVersion   = 7
	concurrentHashes = 2
	overBcryptLimit  = 73
)

func hasher(t *testing.T, start func(), bcrypt bool) *password.Hasher {
	t.Helper()
	config := testsetup.FastPasswordConfig()
	config.MaxConcurrentHashes = concurrentHashes
	config.OnHashStart = start
	config.WriteBcrypt = bcrypt
	return testsetup.NewPasswordHasher(t, config)
}

func NewFixture(t *testing.T) *Fixture {
	t.Helper()
	now, err := time.Parse(time.RFC3339Nano, epoch)
	testlogs.Must(t, err)
	fixture := &Fixture{
		Pool:     postgresstoretest.NewPool(t),
		Clock:    testsetup.NewClock(now),
		HashKey:  testsetup.RandomKey(t, opaquetoken.SealKeyBytes),
		SealKeys: [][]byte{testsetup.RandomKey(t, opaquetoken.SealKeyBytes)},
		Old:      rand.Text(),
		New:      rand.Text(),
	}
	fixture.Store = Wrap(postgresstore.NewCredentialStore(fixture.Pool))
	logger := testlogs.NewJSONLogger(&fixture.Logs, slog.LevelInfo)
	passwords := hasher(t, fixture.startHash, false)
	fixture.Starts.Store(0)
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{})
	fixture.Reset = reset.Config{Store: fixture.Store, Passwords: passwords, Policy: policy, TokenHashKey: slices.Clone(fixture.HashKey), TokenSealKeys: [][]byte{slices.Clone(fixture.SealKeys[0])}, Now: fixture.Clock.Now, Logger: logger, MinDuration: time.Millisecond}
	fixture.Change = change.Config{Store: fixture.Store, Passwords: passwords, Policy: policy, TokenHashKey: slices.Clone(fixture.HashKey), Now: fixture.Clock.Now, Logger: logger}
	fixture.Session = testsetup.NewSessionConfig(t, fixture.Pool, fixture.Clock.Now)
	fixture.Session.Passwords = hasher(t, nil, false)
	fixture.Session.TokenHashKey = slices.Clone(fixture.HashKey)
	fixture.Sessions = testsetup.NewSessionService(t, fixture.Session)
	return fixture
}

func (fixture *Fixture) startHash() { fixture.Starts.Add(1) }

func (fixture *Fixture) Seed(t *testing.T) {
	t.Helper()
	insert := func(username, email string) int64 {
		return testsetup.SeedHashedUser(t, fixture.Pool, fixture.Session.Passwords, fixture.Old, func(hash string) postgresstoretest.User {
			return postgresstoretest.User{Username: username, Email: email, PasswordHash: hash, EmailVerified: true, CredentialVersion: InitialVersion}
		}).ID
	}
	fixture.UserID = insert(OwnerName, OwnerEmail)
	fixture.OtherID = insert("otherUser", OtherEmail)
	fixture.Caller = fixture.login(t, OwnerEmail, fixture.Old, fixture.UserID)
	fixture.Second = fixture.login(t, OwnerEmail, fixture.Old, fixture.UserID)
	fixture.Other = fixture.login(t, OtherEmail, fixture.Old, fixture.OtherID)
}

func (fixture *Fixture) login(t *testing.T, email, secret string, userID int64) session.Grant {
	t.Helper()
	grant, err := fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: email, Password: secret})
	testlogs.Must(t, err)
	if grant.UserID != userID {
		t.Fatal("login returned another account")
	}
	return grant
}

func (fixture *Fixture) Link(t *testing.T, email string) string {
	t.Helper()
	testlogs.Must(t, fixture.ResetService(t).Request(t.Context(), email))
	token := fixture.openLink(t, email, fixture.Read(t))
	fixture.Logs.Reset()
	fixture.Starts.Store(0)
	return token
}

func (fixture *Fixture) Prepare(t *testing.T) Snapshot {
	t.Helper()
	if fixture.UserID == 0 {
		fixture.Seed(t)
	}
	fixture.Link(t, OwnerEmail)
	fixture.Link(t, OtherEmail)
	return fixture.Read(t)
}

func (fixture *Fixture) WantLog(t *testing.T, lines ...testlogs.Line) {
	t.Helper()
	testlogs.WantLines(t, fixture.Logs.Bytes(), testlogs.AnyOrder, lines...)
}

func (fixture *Fixture) ResetService(t *testing.T) *reset.Service {
	t.Helper()
	service, err := reset.NewService(fixture.Reset)
	testlogs.Must(t, err)
	return service
}

func (fixture *Fixture) ChangeService(t *testing.T) *change.Service {
	t.Helper()
	service, err := change.NewService(fixture.Change)
	testlogs.Must(t, err)
	return service
}

func (fixture *Fixture) PasswordCase(t *testing.T, kind string) (string, error) {
	t.Helper()
	var config password.PolicyConfig
	var want error
	candidate := fixture.New
	switch kind {
	case "short":
		candidate, want = "abc", password.ErrTooShort
	case "bcrypt":
		candidate, want = strings.Repeat("x", overBcryptLimit), password.ErrTooLong
	case "fault":
		want = errors.New("fault")
		config.Check = func(context.Context, string) error { return want }
	default:
		t.Fatalf("unknown password case %q", kind)
	}
	policy := testsetup.NewPasswordPolicy(t, config)
	fixture.Reset.Policy, fixture.Change.Policy = policy, policy
	passwords := hasher(t, fixture.startHash, kind == "bcrypt")
	fixture.Reset.Passwords, fixture.Change.Passwords = passwords, passwords
	fixture.Starts.Store(0)
	return candidate, want
}

func (fixture *Fixture) Fault(step string, err error) {
	fixture.Store.fault, fixture.Store.failure = step, err
}

func (fixture *Fixture) Pause(before, locked, after func(context.Context) error) {
	fixture.Store.before, fixture.Store.locked, fixture.Store.after = before, locked, after
}

func (fixture *Fixture) WantRefusal(t *testing.T, before Snapshot, err, want error, attempts int) {
	t.Helper()
	testlogs.WantError(t, err, want)
	fixture.WantUnchanged(t, before, attempts)
}
