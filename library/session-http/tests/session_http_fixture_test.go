package sessionhttptests

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

const (
	loginPath      = "/login"
	refreshPath    = "/sessions/"
	refresh        = refreshPath + "refresh"
	logout         = refreshPath + "logout"
	logoutAll      = refreshPath + "all"
	protectedPath  = "/me"
	accessLife     = time.Hour
	sessionLife    = 24 * time.Hour
	rememberedLife = 30 * sessionLife
	keySize        = 32
	memoryKiB      = 64
	iterations     = 1
	lanes          = 1
	userIDBase     = 10
)

type fixture struct {
	pool         *pgxpool.Pool
	store        logoutStore
	sessions     *session.Service
	handlers     *sessionhttp.Handlers
	server       *httptest.Server
	client       *http.Client
	calls        atomic.Int64
	logs         bytes.Buffer
	causes       []error
	errorContext context.Context
	seconds      atomic.Int64
	passwords    *password.Hasher
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error (%T)", err)
	}
}

func newFixture(t *testing.T, config sessionhttp.Config) *fixture {
	t.Helper()
	passwords, err := password.NewHasher(password.Config{Argon2MemoryKiB: memoryKiB, Argon2Time: iterations, Argon2Threads: lanes})
	must(t, err)
	f := &fixture{pool: postgresstoretest.NewPool(t), passwords: passwords}
	f.seconds.Store(time.Now().Unix())
	f.store.Store = postgresstore.New(f.pool)
	tokens, err := accesstoken.NewIssuer(accesstoken.Config{Secret: key(t), Issuer: rand.Text(), Audience: rand.Text(), Lifetime: accessLife, Now: f.now})
	must(t, err)
	f.sessions, err = session.NewService(session.Config{Store: &f.store, Passwords: f.passwords, AccessTokens: tokens, TokenHashKey: key(t), Now: f.now, Logger: slog.New(slog.DiscardHandler)})
	must(t, err)
	f.handlers = f.build(t, config)
	mux := http.NewServeMux()
	mux.Handle(loginPath, f.handlers.Login())
	mux.Handle(refresh, f.handlers.Refresh())
	mux.Handle(logout, f.handlers.Logout())
	mux.Handle(logoutAll, f.handlers.LogoutAll())
	mux.Handle(protectedPath, f.handlers.RequireUser(http.HandlerFunc(f.protected)))
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	f.client = f.newClient(t)
	return f
}

func (f *fixture) build(t *testing.T, config sessionhttp.Config) *sessionhttp.Handlers {
	t.Helper()
	config.Sessions = f.sessions
	if config.RefreshPath == "" {
		config.RefreshPath = refreshPath
	}
	config.Logger = slog.New(slog.NewJSONHandler(&f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	config.OnError = func(ctx context.Context, err error) {
		f.errorContext = ctx
		f.causes = append(f.causes, err)
	}
	handlers, err := sessionhttp.NewHandlers(config)
	must(t, err)
	return handlers
}

func key(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, keySize)
	_, err := rand.Read(b)
	must(t, err)
	return b
}

func (f *fixture) now() time.Time { return time.Unix(f.seconds.Load(), 0).UTC() }

func (f *fixture) advance(d time.Duration) { f.seconds.Add(int64(d / time.Second)) }

func (f *fixture) seed(t *testing.T, makeUser func(string) postgresstoretest.User) (int64, session.LoginInput) {
	t.Helper()
	return f.seedWithPassword(t, makeUser, " "+rand.Text()+" ")
}

func (f *fixture) seedWithPassword(t *testing.T, makeUser func(string) postgresstoretest.User, plain string) (int64, session.LoginInput) {
	t.Helper()
	hash, err := f.passwords.Hash(t.Context(), plain)
	must(t, err)
	user := makeUser(hash)
	return postgresstoretest.InsertUser(t, f.pool, user), session.LoginInput{Identifier: user.Username, Password: plain}
}

func verifiedFixture(t *testing.T) (*fixture, int64, session.LoginInput) {
	t.Helper()
	f := newFixture(t, sessionhttp.Config{})
	id, input := f.seed(t, mocks.Verified)
	return f, id, input
}

func (f *fixture) newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	must(t, err)
	return &http.Client{Transport: f.server.Client().Transport, Jar: jar}
}

func (f *fixture) protected(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	id, ok := sessionhttp.UserID(r.Context())
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	io.WriteString(w, strconv.FormatInt(id, userIDBase))
}

func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatalf("fixture query failed: %T", err)
	}
}
