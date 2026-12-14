package sessionhttptests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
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
	f.handlers = f.buildHandlers(t, config)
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

func (f *fixture) buildHandlers(t *testing.T, config sessionhttp.Config) *sessionhttp.Handlers {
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

func sendRequest(t *testing.T, client *http.Client, req *http.Request) response {
	t.Helper()
	res, err := client.Do(req)
	must(t, err)
	body, readErr := io.ReadAll(res.Body)
	closeErr := res.Body.Close()
	must(t, readErr)
	must(t, closeErr)
	return response{res.StatusCode, res.Header.Clone(), body}
}

func serveRequest(handler http.Handler, req *http.Request) response {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return response{w.Code, w.Header().Clone(), w.Body.Bytes()}
}

func request(t *testing.T, f *fixture, method, path, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, strings.NewReader(body))
	must(t, err)
	if method == http.MethodPost {
		req.Header.Set(contentType, jsonType)
	}
	return req
}

func credentials(t *testing.T, input session.LoginInput) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"identifier": input.Identifier, "password": input.Password, "remember": input.Remember})
	must(t, err)
	return string(b)
}

func login(t *testing.T, f *fixture, client *http.Client, input session.LoginInput) response {
	t.Helper()
	return sendRequest(t, client, request(t, f, http.MethodPost, loginPath, credentials(t, input)))
}

func (f *fixture) withCookie(t *testing.T, path, name, value string) *http.Request {
	t.Helper()
	method := http.MethodPost
	if path == protectedPath {
		method = http.MethodGet
	}
	req := request(t, f, method, path, "")
	if value != "" {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	return req
}

func (f *fixture) postWithRefreshToken(t *testing.T, path, token string) response {
	t.Helper()
	return sendRequest(t, f.server.Client(), f.withCookie(t, path, refreshName, token))
}

func (f *fixture) startSession(t *testing.T, id int64, input session.LoginInput) sessionTokens {
	t.Helper()
	return f.wantSessionGrant(t, login(t, f, f.newClient(t), input), id)
}

func (f *fixture) post(t *testing.T, path string) response {
	t.Helper()
	return sendRequest(t, f.client, request(t, f, http.MethodPost, path, ""))
}

func (f *fixture) closedPool(t *testing.T) func(error) bool {
	t.Helper()
	f.pool.Close()
	_, cause := f.pool.Acquire(t.Context())
	if cause == nil {
		t.Fatal("closed pool accepted acquisition")
	}
	return func(err error) bool { return errors.Is(err, cause) }
}

type cancelOnStatus struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w cancelOnStatus) WriteHeader(status int) {
	w.cancel()
	w.ResponseRecorder.WriteHeader(status)
}

func (f *fixture) seedOther(t *testing.T) (int64, session.LoginInput) {
	t.Helper()
	return f.seed(t, func(hash string) postgresstoretest.User {
		user := mocks.Verified(hash)
		user.Username = "other"
		user.Email = "other@example.test"
		return user
	})
}

type logoutStore struct {
	session.Store
	limit        bool
	transactions int
}

func (s *logoutStore) InTransaction(ctx context.Context, work func(session.Tx) error) error {
	if s.limit {
		s.transactions++
		if s.transactions > 1 {
			return errors.New("repeated logout transaction")
		}
	}
	return s.Store.InTransaction(ctx, work)
}

const parentKey = "userID"

type parentContext struct {
	context.Context
	id int64
}

func (p parentContext) Value(key any) any {
	if key == parentKey {
		return p.id
	}
	return p.Context.Value(key)
}

type failingBody struct {
	read bool
}

func (b *failingBody) Read([]byte) (int, error) {
	b.read = true
	return 0, io.ErrUnexpectedEOF
}

func (f *fixture) attemptLogin(t *testing.T, input session.LoginInput) response {
	t.Helper()
	return serveRequest(f.handlers.Login(), request(t, f, http.MethodPost, loginPath, credentials(t, input)))
}

func signedInFixture(t *testing.T) (*fixture, int64, sessionTokens) {
	t.Helper()
	f, id, input := verifiedFixture(t)
	return f, id, f.startSession(t, id, input)
}

func (f *fixture) otherSession(t *testing.T) (int64, sessionTokens) {
	t.Helper()
	id, input := f.seedOther(t)
	return id, f.startSession(t, id, input)
}

func (f *fixture) logoutRequest(t *testing.T, token string, extra ...string) *http.Request {
	t.Helper()
	req := f.withCookie(t, logout, refreshName, token)
	for _, value := range extra {
		req.AddCookie(&http.Cookie{Name: refreshName, Value: value})
	}
	return req
}

func (f *fixture) distinctLogoutRequest(t *testing.T, token string, count int) *http.Request {
	t.Helper()
	req := f.logoutRequest(t, token, "")
	for i := 1; i < count; i++ {
		req.AddCookie(&http.Cookie{Name: refreshName, Value: rand.Text()})
	}
	return req
}

type requestKey struct{}

func (f *fixture) failingLogin(t *testing.T) *http.Request {
	t.Helper()
	req := request(t, f, http.MethodPost, loginPath, "")
	req.Body = io.NopCloser(new(failingBody))
	return req
}

func (f *fixture) withoutErrorCallback(t *testing.T) *sessionhttp.Handlers {
	t.Helper()
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{
		Sessions: f.sessions, RefreshPath: refreshPath,
		Logger: slog.New(slog.NewJSONHandler(&f.logs, nil)),
	})
	must(t, err)
	return handlers
}

func (f *fixture) authenticatedRequest(t *testing.T, path string) *http.Request {
	t.Helper()
	id, input := f.seed(t, mocks.Verified)
	tokens := f.startSession(t, id, input)
	switch path {
	case loginPath:
		return request(t, f, http.MethodPost, loginPath, credentials(t, input))
	case protectedPath, logoutAll:
		return f.withCookie(t, path, accessName, tokens.access)
	default:
		return f.withCookie(t, path, refreshName, tokens.refreshToken)
	}
}

func (f *fixture) withRoute(req *http.Request, route string) *http.Request {
	f.resetReports()
	return req.WithContext(context.WithValue(req.Context(), requestKey{}, route))
}

func (f *fixture) cancelledRequests(t *testing.T) map[string]*http.Request {
	t.Helper()
	id, input := f.seed(t, mocks.Verified)
	tokens := f.startSession(t, id, input)
	requests := map[string]*http.Request{
		"body read": f.failingLogin(t),
		"login":     request(t, f, http.MethodPost, loginPath, credentials(t, input)),
		"lookup":    f.withCookie(t, protectedPath, accessName, tokens.access),
	}
	f.pool.Close()
	return requests
}

func (f *fixture) replayRequest(t *testing.T, id int64, token string) (*http.Request, cancelOnStatus) {
	t.Helper()
	f.wantRenewable(t, token, id)
	f.exec(t, mocks.BlockTokenRevocation)
	f.resetReports()
	req := f.withCookie(t, refresh, refreshName, token)
	parent := context.WithValue(req.Context(), requestKey{}, id)
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	return req.WithContext(ctx), cancelOnStatus{httptest.NewRecorder(), cancel}
}

func defaultHandlers(t *testing.T) *sessionhttp.Handlers {
	t.Helper()
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: new(session.Service), RefreshPath: refreshPath})
	must(t, err)
	return handlers
}

func captureDefaultLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	return &logs
}

func mountPanic(mount func() http.Handler) (value any) {
	defer func() { value = recover() }()
	mount()
	return nil
}

func (f *fixture) serveAccessRequest(req *http.Request) response {
	f.resetReports()
	return serveRequest(f.server.Config.Handler, req)
}

func (f *fixture) customAccessRequest(t *testing.T, id int64, token string) (http.Handler, *http.Request, *int) {
	t.Helper()
	const customName = "sid"
	custom := f.buildHandlers(t, sessionhttp.Config{AccessCookieName: customName})

	customReq := f.withCookie(t, protectedPath, customName, token)
	parent := parentContext{customReq.Context(), id + 1}
	customReq = customReq.WithContext(parent)
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Helper()
		calls++
		owner, ok := sessionhttp.UserID(r.Context())
		if !ok || owner != id || r.Context().Value(parentKey) != id+1 {
			t.Fatal("lost verified ID or parent value")
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return custom.RequireUser(next), customReq, &calls
}

func (f *fixture) sessionWithCookies(t *testing.T, id int64, input session.LoginInput, config sessionhttp.Config) sessionTokens {
	t.Helper()
	signedIn := login(t, f, f.newClient(t), input)
	return f.wantCookieGrant(t, signedIn, id, config, time.Time{})
}

func (f *fixture) crossSiteRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()
	req := request(t, f, http.MethodPost, path, body)
	req.Header.Set(fetchSite, "cross-site")
	if path == logoutAll {
		req.Header.Del(contentType)
	}
	for _, cookie := range f.client.Jar.Cookies(req.URL) {
		req.AddCookie(cookie)
	}
	return req
}

func (f *fixture) trustedRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()
	req := request(t, f, http.MethodPost, path, body)
	req.Header.Set("Origin", trusted)
	req.Header.Set(fetchSite, "cross-site")
	return req
}

func browserFixture(t *testing.T) (*fixture, session.LoginInput) {
	t.Helper()
	f, id, input := verifiedFixture(t)
	f.wantSessionGrant(t, login(t, f, f.client, input), id)
	return f, input
}

func (f *fixture) charsetRequest(t *testing.T, path string, id int64, input session.LoginInput) (*http.Request, *failingBody) {
	t.Helper()
	req := request(t, f, http.MethodPost, path, credentials(t, input))
	req.Header.Set(contentType, jsonType+"; charset=utf-8")
	body := new(failingBody)
	if path != loginPath {
		req.Body = io.NopCloser(body)
	}
	if path == logoutAll {
		tokens := f.startSession(t, id, input)
		req.AddCookie(&http.Cookie{Name: accessName, Value: tokens.access})
	}

	return req, body
}

func (f *fixture) unsupportedRequest(t *testing.T, path, media string, input session.LoginInput) *http.Request {
	t.Helper()
	body := ""
	if path == loginPath {
		body = credentials(t, input)
	}
	req := request(t, f, http.MethodPost, path, body)
	req.Header.Del(contentType)
	if media != "" {
		req.Header.Set(contentType, media)
	}

	return req
}

func (f *fixture) paddedLogin(t *testing.T, limit int) (int64, string) {
	t.Helper()
	id, input := f.seed(t, mocks.Verified)
	valid := credentials(t, input)
	return id, valid + strings.Repeat(" ", limit-len(valid))
}

func twoSessions(t *testing.T) (*fixture, int64, sessionTokens, sessionTokens) {
	t.Helper()
	f, id, input := verifiedFixture(t)
	return f, id, f.startSession(t, id, input), f.startSession(t, id, input)
}

func rememberedSession(t *testing.T) (*fixture, int64, sessionTokens, time.Time) {
	t.Helper()
	f, id, input := verifiedFixture(t)
	input.Remember = true
	expires := f.now().Add(rememberedLife)
	signedIn := login(t, f, f.client, input)
	return f, id, f.wantCookieGrant(t, signedIn, id, sessionhttp.Config{}, expires), expires
}

func (f *fixture) logoutWithTransactionLimit(req *http.Request) response {
	f.store.limit = true
	defer func() { f.store.limit = false }()
	return serveRequest(f.handlers.Logout(), req)
}

func trustedOriginFixture(t *testing.T) (*fixture, int64, session.LoginInput) {
	t.Helper()
	origins := []string{trusted}
	f := newFixture(t, sessionhttp.Config{TrustedOrigins: origins})
	origins[0] = ""
	id, input := f.seed(t, mocks.Verified)
	return f, id, input
}

type userSession struct {
	id     int64
	tokens sessionTokens
}

func (f *fixture) twoUsers(t *testing.T, config sessionhttp.Config) (userSession, userSession) {
	t.Helper()
	id, input := f.seed(t, mocks.Verified)
	otherID, otherInput := f.seedOther(t)
	first := f.sessionWithCookies(t, id, input, config)
	second := f.sessionWithCookies(t, otherID, otherInput, config)
	return userSession{id, first}, userSession{otherID, second}
}
