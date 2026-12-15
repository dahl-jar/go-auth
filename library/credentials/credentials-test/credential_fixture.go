package credentialstest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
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
	Now                   time.Time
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
	memoryKiB        = 64
	concurrentHashes = 2
	commonMinimum    = 8
	overPolicyLimit  = 129
	overBcryptLimit  = 73
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func key(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, opaquetoken.SealKeyBytes)
	_, err := rand.Read(secret)
	must(t, err)
	return secret
}

func hasher(t *testing.T, start func(), bcrypt bool) *password.Hasher {
	t.Helper()
	passwords, err := password.NewHasher(password.Config{
		Argon2MemoryKiB: memoryKiB, Argon2Time: 1, Argon2Threads: 1,
		MaxConcurrentHashes: concurrentHashes, OnHashStart: start, WriteBcrypt: bcrypt,
	})
	must(t, err)
	return passwords
}

func NewFixture(t *testing.T) *Fixture {
	t.Helper()
	now, err := time.Parse(time.RFC3339Nano, epoch)
	must(t, err)
	fixture := &Fixture{Pool: postgresstoretest.NewPool(t), Now: now, HashKey: key(t), SealKeys: [][]byte{key(t)}, Old: rand.Text(), New: rand.Text()}
	fixture.Store = Wrap(postgresstore.NewCredentialStore(fixture.Pool))
	clock := func() time.Time { return fixture.Now }
	logger := slog.New(slog.NewJSONHandler(&fixture.Logs, nil))
	passwords := hasher(t, fixture.startHash, false)
	fixture.Starts.Store(0)
	policy, err := password.NewPolicy(password.PolicyConfig{})
	must(t, err)
	fixture.Reset = reset.Config{Store: fixture.Store, Passwords: passwords, Policy: policy, TokenHashKey: slices.Clone(fixture.HashKey), TokenSealKeys: [][]byte{slices.Clone(fixture.SealKeys[0])}, Now: clock, Logger: logger, MinDuration: time.Millisecond}
	fixture.Change = change.Config{Store: fixture.Store, Passwords: passwords, Policy: policy, TokenHashKey: slices.Clone(fixture.HashKey), Now: clock, Logger: logger}
	issuer, err := accesstoken.NewIssuer(accesstoken.Config{Secret: key(t), Issuer: rand.Text(), Audience: rand.Text(), Lifetime: time.Hour, Now: clock})
	must(t, err)
	fixture.Session = session.Config{Store: postgresstore.New(fixture.Pool), Passwords: hasher(t, nil, false), TokenHashKey: slices.Clone(fixture.HashKey), AccessTokens: issuer, Now: clock, Logger: slog.New(slog.DiscardHandler)}
	fixture.Sessions, err = session.NewService(fixture.Session)
	must(t, err)
	return fixture
}

func (fixture *Fixture) startHash() { fixture.Starts.Add(1) }

func (fixture *Fixture) Seed(t *testing.T) {
	t.Helper()
	insert := func(username, email string) int64 {
		hash, err := fixture.Session.Passwords.Hash(t.Context(), fixture.Old)
		must(t, err)
		return postgresstoretest.InsertUser(t, fixture.Pool, postgresstoretest.User{Username: username, Email: email, PasswordHash: hash, EmailVerified: true, CredentialVersion: InitialVersion})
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
	must(t, err)
	if grant.UserID != userID {
		t.Fatal("login returned another account")
	}
	return grant
}

func (fixture *Fixture) Link(t *testing.T, email string) string {
	t.Helper()
	must(t, fixture.ResetService(t).Request(t.Context(), email))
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

func (fixture *Fixture) WantLog(t *testing.T, lines ...map[string]any) {
	t.Helper()
	expected, err := json.Marshal(lines)
	must(t, err)
	var remaining []map[string]any
	must(t, json.Unmarshal(expected, &remaining))
	decoder := json.NewDecoder(bytes.NewReader(fixture.Logs.Bytes()))
	for decoder.More() {
		var record map[string]any
		must(t, decoder.Decode(&record))
		delete(record, "time")
		index := slices.IndexFunc(remaining, func(line map[string]any) bool { return reflect.DeepEqual(record, line) })
		if index < 0 {
			t.Fatal("unexpected log record or fields")
		}
		remaining = slices.Delete(remaining, index, index+1)
	}
	if len(remaining) != 0 {
		t.Fatalf("missing %d log records", len(remaining))
	}
}

func WantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || !errors.Is(want, err) || (err != nil && err.Error() != want.Error()) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func (fixture *Fixture) ResetService(t *testing.T) *reset.Service {
	t.Helper()
	service, err := reset.NewService(fixture.Reset)
	must(t, err)
	return service
}

func (fixture *Fixture) ChangeService(t *testing.T) *change.Service {
	t.Helper()
	service, err := change.NewService(fixture.Change)
	must(t, err)
	return service
}

func (fixture *Fixture) PasswordCase(t *testing.T, kind string, cancel context.CancelFunc) (string, error) {
	t.Helper()
	var config password.PolicyConfig
	var want error
	candidate := fixture.New
	switch kind {
	case "short":
		candidate, want = "abc", password.ErrTooShort
	case "long":
		candidate, want = strings.Repeat("x", overPolicyLimit), password.ErrOverMaxLength
	case "common":
		config.MinLength = commonMinimum
		candidate, want = "password", password.ErrCommon
	case "bcrypt":
		candidate, want = strings.Repeat("x", overBcryptLimit), password.ErrTooLong
	case "fault":
		want = errors.New("fault")
		config.Check = func(context.Context, string) error { return want }
	case "cancel":
		config.Check = func(context.Context, string) error { cancel(); return nil }
		want = context.Canceled
	default:
		t.Fatalf("unknown password case %q", kind)
	}
	policy, err := password.NewPolicy(config)
	must(t, err)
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

func (fixture *Fixture) WaitForLock(t *testing.T, ctx context.Context, done <-chan error) {
	t.Helper()
	observer, err := pgx.ConnectConfig(ctx, fixture.Pool.Config().ConnConfig)
	must(t, err)
	defer func() { must(t, observer.Close(context.WithoutCancel(ctx))) }()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			t.Fatalf("operation completed before lock wait: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
			var blocked bool
			must(t, observer.QueryRow(ctx, ReadWait).Scan(&blocked))
			if blocked {
				return
			}
		}
	}
}

func (fixture *Fixture) WantRefusal(t *testing.T, before Snapshot, err, want error, attempts int) {
	t.Helper()
	WantError(t, err, want)
	fixture.WantUnchanged(t, before, attempts)
}
