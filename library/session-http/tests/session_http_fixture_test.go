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
	"testing/iotest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

const (
	loginPath     = "/login"
	signupPath    = "/signup"
	refreshPath   = "/sessions/"
	refresh       = refreshPath + "refresh"
	logout        = refreshPath + "logout"
	logoutAll     = refreshPath + "all"
	protectedPath = "/me"
	firstPeer     = "192.0.2.1:443"
	secondPeer    = "192.0.2.2:443"
	idleLimit     = 7 * 24 * time.Hour
	userIDBase    = 10
)

type sessionFixture struct {
	pool         *pgxpool.Pool
	store        countingStore
	sessions     *session.Service
	handlers     *sessionhttp.Handlers
	config       sessionhttp.Config
	routes       http.Handler
	server       *httptest.Server
	client       *http.Client
	calls        atomic.Int64
	logs         bytes.Buffer
	causes       []error
	errorContext context.Context
	clock        *testsetup.Clock
	passwords    *password.Hasher
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error (%T)", err)
	}
}

func newFixture(t *testing.T, config sessionhttp.Config) *sessionFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	clock := testsetup.NewClock(time.Now().UTC().Truncate(time.Second))
	sessionConfig := testsetup.NewSessionConfig(t, pool, clock.Now)
	fixture := &sessionFixture{pool: pool, clock: clock, passwords: sessionConfig.Passwords, config: config}
	fixture.store.Store = sessionConfig.Store
	sessionConfig.Store = &fixture.store
	fixture.sessions = testsetup.NewSessionService(t, sessionConfig)
	fixture.handlers = fixture.buildHandlers(t, config)
	mux := http.NewServeMux()
	mux.Handle(loginPath, fixture.handlers.Login())
	mux.Handle(refresh, fixture.handlers.Refresh())
	mux.Handle(logout, fixture.handlers.Logout())
	mux.Handle(logoutAll, fixture.handlers.LogoutAll())
	mux.Handle(protectedPath, fixture.handlers.RequireUser(http.HandlerFunc(fixture.protected)))
	fixture.routes = mux
	fixture.server = httptest.NewTLSServer(mux)
	t.Cleanup(fixture.server.Close)
	jar, err := cookiejar.New(nil)
	must(t, err)
	fixture.client = &http.Client{Transport: fixture.server.Client().Transport, Jar: jar}
	return fixture
}

func (fixture *sessionFixture) buildHandlers(t *testing.T, config sessionhttp.Config) *sessionhttp.Handlers {
	t.Helper()
	config.Sessions = fixture.sessions
	if config.RefreshPath == "" {
		config.RefreshPath = refreshPath
	}
	config.Logger = testlogs.NewJSONLogger(&fixture.logs, slog.LevelDebug)
	config.OnError = func(ctx context.Context, err error) {
		fixture.errorContext = ctx
		fixture.causes = append(fixture.causes, err)
	}
	handlers, err := sessionhttp.NewHandlers(config)
	must(t, err)
	return handlers
}

func (fixture *sessionFixture) seed(t *testing.T, makeUser func(string) postgresstoretest.User) (int64, session.LoginInput) {
	t.Helper()
	seeded := testsetup.SeedHashedUser(t, fixture.pool, fixture.passwords, " "+rand.Text()+" ", makeUser)
	return seeded.ID, seeded.Input
}

func verifiedFixture(t *testing.T) (*sessionFixture, int64, session.LoginInput) {
	t.Helper()
	fixture := newFixture(t, sessionhttp.Config{})
	userID, input := fixture.seed(t, testsetup.VerifiedUser)
	return fixture, userID, input
}

func (fixture *sessionFixture) protected(writer http.ResponseWriter, request *http.Request) {
	fixture.calls.Add(1)
	userID, ok := sessionhttp.UserID(request.Context())
	if !ok {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	io.WriteString(writer, strconv.FormatInt(userID, userIDBase))
}

func (fixture *sessionFixture) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := fixture.pool.Exec(t.Context(), query); err != nil {
		t.Fatalf("fixture query failed: %T", err)
	}
}

func sendRequest(t *testing.T, client *http.Client, request *http.Request) response {
	t.Helper()
	httpResponse, err := client.Do(request)
	must(t, err)
	body, readErr := io.ReadAll(httpResponse.Body)
	closeErr := httpResponse.Body.Close()
	must(t, errors.Join(readErr, closeErr))
	return response{httpResponse.StatusCode, httpResponse.Header.Clone(), body}
}

func serveRequest(handler http.Handler, request *http.Request) response {
	writer := httptest.NewRecorder()
	writer.Code = 0
	handler.ServeHTTP(writer, request)
	return response{writer.Code, writer.Header().Clone(), writer.Body.Bytes()}
}

func newRequest(t *testing.T, fixture *sessionFixture, method, path, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, fixture.server.URL+path, strings.NewReader(body))
	must(t, err)
	request.RemoteAddr = firstPeer
	if method == http.MethodPost {
		request.Header.Set(contentType, jsonType)
	}
	return request
}

func credentials(t *testing.T, input session.LoginInput) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"identifier": input.Identifier, "password": input.Password, "remember": input.Remember})
	must(t, err)
	return string(encoded)
}

func (fixture *sessionFixture) withCookie(t *testing.T, path, name, value string) *http.Request {
	t.Helper()
	method := http.MethodPost
	if path == protectedPath {
		method = http.MethodGet
	}
	request := newRequest(t, fixture, method, path, "")
	if value != "" {
		request.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	return request
}

func (fixture *sessionFixture) postWithRefreshToken(t *testing.T, token string) response {
	t.Helper()
	return sendRequest(t, fixture.server.Client(), fixture.withCookie(t, refresh, refreshName, token))
}

func (fixture *sessionFixture) post(t *testing.T, path, body string) response {
	t.Helper()
	return sendRequest(t, fixture.client, newRequest(t, fixture, http.MethodPost, path, body))
}

type cancelOnStatus struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (writer cancelOnStatus) WriteHeader(status int) {
	writer.cancel()
	writer.ResponseRecorder.WriteHeader(status)
}

func (fixture *sessionFixture) seedOther(t *testing.T) (int64, session.LoginInput) {
	t.Helper()
	return fixture.seed(t, func(hash string) postgresstoretest.User {
		user := testsetup.VerifiedUser(hash)
		user.Username = "other"
		user.Email = "other@example.test"
		return user
	})
}

type countingStore struct {
	session.Store
	transactions atomic.Int64
	failure      error
}

func (store *countingStore) InTransaction(ctx context.Context, work func(session.Tx) error) error {
	store.transactions.Add(1)
	if store.failure != nil {
		return store.failure
	}
	return store.Store.InTransaction(ctx, work)
}

const parentKey = "userID"

type parentContext struct {
	context.Context
	value int64
}

func (parent parentContext) Value(key any) any {
	if key == parentKey {
		return parent.value
	}
	return parent.Context.Value(key)
}

func (fixture *sessionFixture) attemptLogin(t *testing.T, input session.LoginInput) response {
	t.Helper()
	return serveRequest(fixture.handlers.Login(), newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input)))
}

func signedInFixture(t *testing.T) (*sessionFixture, int64, sessionTokens) {
	t.Helper()
	fixture, userID, input := verifiedFixture(t)
	return fixture, userID, fixture.sessionWithCookies(t, userID, input)
}

func (fixture *sessionFixture) otherSession(t *testing.T) (int64, sessionTokens) {
	t.Helper()
	userID, input := fixture.seedOther(t)
	return userID, fixture.sessionWithCookies(t, userID, input)
}

func (fixture *sessionFixture) logoutRequest(t *testing.T, token string, extra ...string) *http.Request {
	t.Helper()
	request := fixture.withCookie(t, logout, refreshName, token)
	for _, value := range extra {
		request.AddCookie(&http.Cookie{Name: refreshName, Value: value})
	}
	return request
}

func (fixture *sessionFixture) distinctLogoutRequest(t *testing.T, token string, count int) *http.Request {
	t.Helper()
	request := fixture.logoutRequest(t, token, "")
	for i := 1; i < count; i++ {
		request.AddCookie(&http.Cookie{Name: refreshName, Value: rand.Text()})
	}
	return request
}

type requestKey struct{}

func (fixture *sessionFixture) brokenRequest(t *testing.T, path string, failure error) *http.Request {
	t.Helper()
	request := fixture.withCookie(t, path, refreshName, rand.Text())
	request.Body = io.NopCloser(iotest.ErrReader(failure))
	return request
}

func (fixture *sessionFixture) withoutErrorCallback(t *testing.T) *sessionhttp.Handlers {
	t.Helper()
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: fixture.sessions, RefreshPath: refreshPath, Logger: testlogs.NewJSONLogger(&fixture.logs, slog.LevelInfo)})
	must(t, err)
	return handlers
}

func (fixture *sessionFixture) authenticatedRequest(t *testing.T, path string) *http.Request {
	t.Helper()
	userID, input := fixture.seed(t, testsetup.VerifiedUser)
	tokens := fixture.sessionWithCookies(t, userID, input)
	switch path {
	case loginPath:
		return newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input))
	case protectedPath, logoutAll:
		return fixture.withCookie(t, path, accessName, tokens.access)
	default:
		return fixture.withCookie(t, path, refreshName, tokens.refreshToken)
	}
}

func (fixture *sessionFixture) withRoute(request *http.Request, route string) *http.Request {
	fixture.resetReports()
	return request.WithContext(context.WithValue(request.Context(), requestKey{}, route))
}

func (fixture *sessionFixture) replayRequest(t *testing.T, userID int64, token string) (*http.Request, cancelOnStatus) {
	t.Helper()
	fixture.wantRenewable(t, token, userID)
	fixture.exec(t, testlocks.BlockRefreshRevocation)
	fixture.resetReports()
	request := fixture.withCookie(t, refresh, refreshName, token)
	parent := context.WithValue(request.Context(), requestKey{}, userID)
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	return request.WithContext(ctx), cancelOnStatus{httptest.NewRecorder(), cancel}
}

func (fixture *sessionFixture) sessionWithCookies(t *testing.T, userID int64, input session.LoginInput) sessionTokens {
	t.Helper()
	return fixture.wantCookieGrant(t, fixture.attemptLogin(t, input), userID, time.Time{})
}

func (fixture *sessionFixture) crossSiteRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()
	request := newRequest(t, fixture, http.MethodPost, path, body)
	request.Header.Set(fetchSite, "cross-site")
	if path == logoutAll {
		request.Header.Del(contentType)
	}
	for _, cookie := range fixture.client.Jar.Cookies(request.URL) {
		request.AddCookie(cookie)
	}
	return request
}

func (fixture *sessionFixture) trustedRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()
	request := newRequest(t, fixture, http.MethodPost, path, body)
	request.Header.Set("Origin", trusted)
	request.Header.Set(fetchSite, "cross-site")
	return request
}

func browserFixture(t *testing.T) (*sessionFixture, session.LoginInput) {
	t.Helper()
	fixture, userID, input := verifiedFixture(t)
	fixture.wantSessionGrant(t, fixture.post(t, loginPath, credentials(t, input)), userID)
	return fixture, input
}

type recordingHandler struct {
	calls       int
	userID      int64
	hasUser     bool
	parentValue any
}

func (handler *recordingHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	handler.calls++
	handler.userID, handler.hasUser = sessionhttp.UserID(request.Context())
	handler.parentValue = request.Context().Value(parentKey)
	writer.WriteHeader(http.StatusNoContent)
}

func (fixture *sessionFixture) limitedHandlers(t *testing.T) (*sessionhttp.Handlers, *ratelimit.Service) {
	t.Helper()
	const epochSeconds, fractionalNanos = 1800000000, 123456789
	clock := testsetup.NewClock(time.Unix(epochSeconds, fractionalNanos).UTC())
	service, err := ratelimit.NewService(ratelimit.Config{
		Store: postgresstore.NewRateLimitStore(fixture.pool), Now: clock.Now,
		Logger: testlogs.NewJSONLogger(&fixture.logs, slog.LevelDebug),
		Limits: map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionLogin: {Capacity: 1, RefillTokens: 1, RefillPeriod: time.Minute}},
	})
	must(t, err)
	return fixture.buildHandlers(t, sessionhttp.Config{LoginLimit: service.Limit(ratelimit.ActionLogin)}), service
}
