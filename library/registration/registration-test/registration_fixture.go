package registrationtest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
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
	CheckCode  = "23514"
	ColumnCode = "42703"
)

type (
	Input   struct{ Username, Email, Password string }
	Line    = testlogs.Line
	Fixture struct {
		Pool          *pgxpool.Pool
		Clock         *testsetup.Clock
		Signup        signup.Config
		Verification  verification.Config
		Input         Input
		Logs          bytes.Buffer
		Hashes, Ticks atomic.Int64
	}
)

func DatabaseError(t *testing.T, err error, code string) {
	t.Helper()
	if !testlocks.HasCode(err, code) || (code == CheckCode && !testlocks.HasConstraint(err, testlocks.RejectOutboxConstraint)) {
		t.Fatalf("database error = %v, want %s", err, code)
	}
}

func NewFixture(t *testing.T) *Fixture {
	t.Helper()
	startTime, err := time.Parse(time.RFC3339, epoch)
	testlogs.Must(t, err)
	fixture := &Fixture{Pool: postgresstoretest.NewPool(t), Clock: testsetup.NewClock(startTime), Input: Input{Username: "user", Email: UserEmail, Password: rand.Text()}}
	key := testsetup.RandomKey(t, opaquetoken.MinKeyBytes)
	keys := [][]byte{testsetup.RandomKey(t, opaquetoken.SealKeyBytes), testsetup.RandomKey(t, opaquetoken.SealKeyBytes)}
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{})
	store := postgresstore.NewRegistrationStore(fixture.Pool)
	logger := testlogs.NewJSONLogger(&fixture.Logs, slog.LevelInfo)
	clock := func() time.Time { fixture.Ticks.Add(1); return fixture.Clock.Now() }
	fixture.Signup = signup.Config{Store: store, TokenHashKey: key, TokenSealKeys: keys, MinDuration: time.Millisecond, Logger: logger, Now: clock}
	fixture.Verification = verification.Config{Store: store, TokenHashKey: key, Policy: policy, Passwords: fixture.Hasher(t, password.Config{}), Logger: logger, Now: clock}
	return fixture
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
	fast := testsetup.FastPasswordConfig()
	config.Argon2MemoryKiB = fast.Argon2MemoryKiB
	config.Argon2Time = fast.Argon2Time
	config.Argon2Threads = fast.Argon2Threads
	config.MaxConcurrentHashes = Contenders
	config.OnHashStart = func() { fixture.Hashes.Add(1) }
	hasher := testsetup.NewPasswordHasher(t, config)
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
	testlogs.Must(t, err)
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
	testlogs.Must(t, err)
	return service
}

func (fixture *Fixture) Advance(duration time.Duration) {
	fixture.Clock.Advance(duration)
	fixture.Logs.Reset()
	fixture.Hashes.Store(0)
	fixture.Ticks.Store(0)
}

func (fixture *Fixture) Starts(t *testing.T, count int64) {
	t.Helper()
	testlogs.WantHashStarts(t, fixture.Hashes.Load(), count)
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
	testlogs.WantLines(t, fixture.Logs.Bytes(), testlogs.AnyOrder, want...)
	fixture.Logs.Reset()
}
