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
	pg, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || pg.Code != code || (code == CheckCode && pg.ConstraintName != constraint) {
		t.Fatalf("database error = %v, want %s", err, code)
	}
}

func NewFixture(t *testing.T) *Fixture {
	t.Helper()
	at, err := time.Parse(time.RFC3339, epoch)
	Must(t, err)
	f := &Fixture{Pool: postgresstoretest.NewPool(t), Now: at, Input: Input{Username: "user", Email: UserEmail, Password: rand.Text()}}
	key := randomKey(t, opaquetoken.MinKeyBytes)
	keys := [][]byte{randomKey(t, opaquetoken.SealKeyBytes), randomKey(t, opaquetoken.SealKeyBytes)}
	policy, err := password.NewPolicy(password.PolicyConfig{})
	Must(t, err)
	store := postgresstore.NewRegistrationStore(f.Pool)
	logger := slog.New(slog.NewJSONHandler(&f.Logs, nil))
	clock := func() time.Time { f.Ticks.Add(1); return f.Now }
	f.Signup = signup.Config{Store: store, TokenHashKey: key, TokenSealKeys: keys, MinDuration: time.Millisecond, Logger: logger, Now: clock}
	f.Verification = verification.Config{Store: store, TokenHashKey: key, Policy: policy, Passwords: f.Hasher(t, password.Config{}), Logger: logger, Now: clock}
	return f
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
	f := NewFixture(t)
	f.Signup.TokenLifetime = ShortLife
	f.Signup.LinkCooldown = ShortLink
	f.Signup.NoticeCooldown = ShortNotice
	return f
}

func Other() Input { return Input{Username: OtherName, Email: OtherEmail, Password: rand.Text()} }

func (f *Fixture) Hasher(t *testing.T, c password.Config) *password.Hasher {
	t.Helper()
	c.Argon2MemoryKiB = memoryKiB
	c.Argon2Time = 1
	c.Argon2Threads = 1
	c.MaxConcurrentHashes = Contenders
	c.OnHashStart = func() { f.Hashes.Add(1) }
	h, err := password.NewHasher(c)
	Must(t, err)
	f.Hashes.Store(0)
	return h
}

func (f *Fixture) NewSignup(t *testing.T, store *Store) *signup.Service {
	t.Helper()
	c := f.Signup
	if store != nil {
		store.transactions = c.Store
		c.Store = store
	}
	s, err := signup.NewService(c)
	Must(t, err)
	return s
}

func (f *Fixture) NewVerification(t *testing.T, store *Store) *verification.Service {
	t.Helper()
	c := f.Verification
	if store != nil {
		store.real = c.Store
		store.transactions = c.Store
		c.Store = store
	}
	s, err := verification.NewService(c)
	Must(t, err)
	return s
}

func (f *Fixture) Advance(d time.Duration) {
	f.Now = f.Now.Add(d)
	f.Logs.Reset()
	f.Hashes.Store(0)
	f.Ticks.Store(0)
}

func (f *Fixture) Starts(t *testing.T, n int64) {
	t.Helper()
	if got := f.Hashes.Load(); got != n {
		t.Fatalf("hash starts = %d, want %d", got, n)
	}
}

func (f *Fixture) Records(t *testing.T) []Line {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(f.Logs.Bytes()))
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

func number(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

func identified(l Line, id int64) Line {
	if id != 0 {
		l[idKey] = number(id)
	}
	return l
}

func Accepted(msg, outcome string, id int64) Line {
	return identified(Line{LevelKey: Info, MessageKey: msg, "outcome": outcome}, id)
}

func Refused(msg, reason string, id int64) Line {
	return identified(Line{LevelKey: "WARN", MessageKey: msg, "reason": reason}, id)
}

func Purged(n int64) Line {
	return Line{LevelKey: Info, MessageKey: "purged expired links", "count": number(n)}
}

func (f *Fixture) Expect(t *testing.T, want ...Line) {
	t.Helper()
	got := f.Records(t)
	for _, l := range want {
		i := slices.IndexFunc(got, func(entry Line) bool { return maps.Equal(entry, l) })
		if i < 0 {
			t.Fatalf("missing log %v in %v", l, got)
		}
		got = slices.Delete(got, i, i+1)
	}
	if len(got) != 0 {
		t.Fatalf("unexpected logs: %v", got)
	}
	f.Logs.Reset()
}
