package registrationtest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	Contenders  = 2
	ShortLife   = 4 * time.Second
	ShortLink   = 2 * time.Second
	ShortNotice = 3 * time.Second
	LinkQueued  = "link_queued"
	memoryKiB   = 64
	RaceTimeout = 10 * time.Second
	Day         = 24 * time.Hour

	Cooldown   = time.Minute
	epoch      = "2026-12-12T12:00:00Z"
	UserEmail  = "User@Example.com"
	OtherName  = "otherUser"
	OtherEmail = "other@example.com"
)

const (
	Verified = "verified"
	Deleted  = "deleted"
	Created  = "created"
	Ignored  = "deleted_ignored"
	Queued   = "notice_queued"
	Limited  = "notice_cooldown"

	Early = "cooldown"
)

const (
	RegistrationOK = "accepted registration"
	VerificationOK = "created account"

	RegistrationBad = "refused registration"
	VerificationBad = "refused verification"

	Taken       = "username taken"
	EmailReason = "invalid email"
	Expired     = "token expired"
)

const (
	LevelKey   = "level"
	MessageKey = "msg"
	Info       = "INFO"
	idKey      = "user_id"
	constraint = "refuse_message"
	CheckCode  = "23514"
	ColumnCode = "42703"
)

type (
	Input   struct{ Username, Email, Password string }
	Line    = map[string]any
	Fixture struct {
		observer      *pgx.Conn
		Pool          *pgxpool.Pool
		Now           time.Time
		Signup        signup.Config
		Verification  verification.Config
		Input         Input
		Logs          bytes.Buffer
		Hashes, Ticks atomic.Int64
	}
)

func Must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func WantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func DatabaseError(t *testing.T, err error, code string) {
	t.Helper()
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || postgresError.Code != code || (code == CheckCode && postgresError.ConstraintName != constraint) {
		t.Fatalf("database error = %v, want %s", err, code)
	}
}

func NewFixture(t *testing.T) *Fixture {
	t.Helper()
	startTime, err := time.Parse(time.RFC3339, epoch)
	Must(t, err)
	fixture := &Fixture{Pool: postgresstoretest.NewPool(t), Now: startTime, Input: Input{Username: "user", Email: UserEmail, Password: rand.Text()}}
	key := randomKey(t, opaquetoken.MinKeyBytes)
	keys := [][]byte{randomKey(t, opaquetoken.SealKeyBytes), randomKey(t, opaquetoken.SealKeyBytes)}
	policy, err := password.NewPolicy(password.PolicyConfig{})
	Must(t, err)
	store := postgresstore.NewRegistrationStore(fixture.Pool)
	logger := slog.New(slog.NewJSONHandler(&fixture.Logs, nil))
	clock := func() time.Time { fixture.Ticks.Add(1); return fixture.Now }
	fixture.Signup = signup.Config{Store: store, TokenHashKey: key, TokenSealKeys: keys, MinDuration: time.Millisecond, Logger: logger, Now: clock}
	fixture.Verification = verification.Config{Store: store, TokenHashKey: key, Policy: policy, Passwords: fixture.Hasher(t, password.Config{}), Logger: logger, Now: clock}
	return fixture
}

func randomKey(t *testing.T, size int) []byte {
	t.Helper()
	key := make([]byte, size)
	_, err := rand.Read(key)
	Must(t, err)
	return key
}

func Custom(t *testing.T) *Fixture {
	t.Helper()
	fixture := NewFixture(t)
	fixture.Signup.TokenLifetime = ShortLife
	fixture.Signup.LinkCooldown = ShortLink
	fixture.Signup.NoticeCooldown = ShortNotice
	return fixture
}

func Other() Input { return Input{Username: OtherName, Email: OtherEmail, Password: rand.Text()} }

func (fixture *Fixture) Hasher(t *testing.T, config password.Config) *password.Hasher {
	t.Helper()
	config.Argon2MemoryKiB = memoryKiB
	config.Argon2Time = 1
	config.Argon2Threads = 1
	config.MaxConcurrentHashes = Contenders
	config.OnHashStart = func() { fixture.Hashes.Add(1) }
	hasher, err := password.NewHasher(config)
	Must(t, err)
	fixture.Hashes.Store(0)
	return hasher
}

func (fixture *Fixture) NewSignup(t *testing.T, store *Store) *signup.Service {
	t.Helper()
	config := fixture.Signup
	if store != nil {
		store.transactions = config.Store
		config.Store = store
	}
	service, err := signup.NewService(config)
	Must(t, err)
	return service
}

func (fixture *Fixture) NewVerification(t *testing.T, store *Store) *verification.Service {
	t.Helper()
	config := fixture.Verification
	if store != nil {
		store.real = config.Store
		store.transactions = config.Store
		config.Store = store
	}
	service, err := verification.NewService(config)
	Must(t, err)
	return service
}

func (fixture *Fixture) Advance(duration time.Duration) {
	fixture.Now = fixture.Now.Add(duration)
	fixture.Logs.Reset()
	fixture.Hashes.Store(0)
	fixture.Ticks.Store(0)
}

func (fixture *Fixture) Starts(t *testing.T, count int64) {
	t.Helper()
	if actual := fixture.Hashes.Load(); actual != count {
		t.Fatalf("hash starts = %d, want %d", actual, count)
	}
}

func (fixture *Fixture) Records(t *testing.T) []Line {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(fixture.Logs.Bytes()))
	decoder.UseNumber()
	var lines []Line
	for decoder.More() {
		var entry Line
		Must(t, decoder.Decode(&entry))
		delete(entry, "time")
		lines = append(lines, entry)
	}
	return lines
}

func number(count int64) json.Number { return json.Number(strconv.FormatInt(count, 10)) }

func identified(line Line, userID int64) Line {
	if userID != 0 {
		line[idKey] = number(userID)
	}
	return line
}

func Accepted(message, outcome string, userID int64) Line {
	return identified(Line{LevelKey: Info, MessageKey: message, "outcome": outcome}, userID)
}

func Refused(message, reason string, userID int64) Line {
	return identified(Line{LevelKey: "WARN", MessageKey: message, "reason": reason}, userID)
}

func Purged(count int64) Line {
	return Line{LevelKey: Info, MessageKey: "purged expired links", "count": number(count)}
}

func (fixture *Fixture) Expect(t *testing.T, want ...Line) {
	t.Helper()
	actual := fixture.Records(t)
	for _, line := range want {
		index := slices.IndexFunc(actual, func(entry Line) bool { return maps.Equal(entry, line) })
		if index < 0 {
			t.Fatalf("missing log %v in %v", line, actual)
		}
		actual = slices.Delete(actual, index, index+1)
	}
	if len(actual) != 0 {
		t.Fatalf("unexpected logs: %v", actual)
	}
	fixture.Logs.Reset()
}
