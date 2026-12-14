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

type sessionFixture struct {
	pool         *pgxpool.Pool
	store        countingStore
	sessions     *session.Service
	handlers     *sessionhttp.Handlers
	routes       http.Handler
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

func newFixture(t *testing.T, config sessionhttp.Config) *sessionFixture {
	t.Helper()
	passwords, err := password.NewHasher(password.Config{Argon2MemoryKiB: memoryKiB, Argon2Time: iterations, Argon2Threads: lanes})
	must(t, err)
	fixture := &sessionFixture{pool: postgresstoretest.NewPool(t), passwords: passwords}
	fixture.seconds.Store(time.Now().Unix())
	fixture.store.Store = postgresstore.New(fixture.pool)
	tokens, err := accesstoken.NewIssuer(accesstoken.Config{Secret: key(t), Issuer: rand.Text(), Audience: rand.Text(), Lifetime: accessLife, Now: fixture.now})
	must(t, err)
	fixture.sessions, err = session.NewService(session.Config{Store: &fixture.store, Passwords: fixture.passwords, AccessTokens: tokens, TokenHashKey: key(t), Now: fixture.now, Logger: slog.New(slog.DiscardHandler)})
	must(t, err)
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
	fixture.client = fixture.newClient(t)
	return fixture
}

func (fixture *sessionFixture) buildHandlers(t *testing.T, config sessionhttp.Config) *sessionhttp.Handlers {
	t.Helper()
	config.Sessions = fixture.sessions
	if config.RefreshPath == "" {
		config.RefreshPath = refreshPath
	}
	config.Logger = slog.New(slog.NewJSONHandler(&fixture.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	config.OnError = func(ctx context.Context, err error) {
		fixture.errorContext = ctx
		fixture.causes = append(fixture.causes, err)
	}
	handlers, err := sessionhttp.NewHandlers(config)
	must(t, err)
	return handlers
}

func key(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, keySize)
	_, err := rand.Read(secret)
	must(t, err)
	return secret
}

func (fixture *sessionFixture) now() time.Time { return time.Unix(fixture.seconds.Load(), 0).UTC() }

func (fixture *sessionFixture) advance(duration time.Duration) {
	fixture.seconds.Add(int64(duration / time.Second))
}

func (fixture *sessionFixture) seed(t *testing.T, makeUser func(string) postgresstoretest.User) (int64, session.LoginInput) {
	t.Helper()
	return fixture.seedWithPassword(t, makeUser, " "+rand.Text()+" ")
}

func (fixture *sessionFixture) seedWithPassword(t *testing.T, makeUser func(string) postgresstoretest.User, plain string) (int64, session.LoginInput) {
	t.Helper()
	hash, err := fixture.passwords.Hash(t.Context(), plain)
	must(t, err)
	user := makeUser(hash)
	return postgresstoretest.InsertUser(t, fixture.pool, user), session.LoginInput{Identifier: user.Username, Password: plain}
}

func verifiedFixture(t *testing.T) (*sessionFixture, int64, session.LoginInput) {
	t.Helper()
	fixture := newFixture(t, sessionhttp.Config{})
	userID, input := fixture.seed(t, mocks.Verified)
	return fixture, userID, input
}

func (fixture *sessionFixture) newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	must(t, err)
	return &http.Client{Transport: fixture.server.Client().Transport, Jar: jar}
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

func (fixture *sessionFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := fixture.pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatalf("fixture query failed: %T", err)
	}
}

func sendRequest(t *testing.T, client *http.Client, request *http.Request) response {
	t.Helper()
	httpResponse, err := client.Do(request)
	must(t, err)
	body, readErr := io.ReadAll(httpResponse.Body)
	closeErr := httpResponse.Body.Close()
	must(t, readErr)
	must(t, closeErr)
	return response{httpResponse.StatusCode, httpResponse.Header.Clone(), body}
}

func serveRequest(handler http.Handler, request *http.Request) response {
	writer := httptest.NewRecorder()
	handler.ServeHTTP(writer, request)
	return response{writer.Code, writer.Header().Clone(), writer.Body.Bytes()}
}

func newRequest(t *testing.T, fixture *sessionFixture, method, path, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, fixture.server.URL+path, strings.NewReader(body))
	must(t, err)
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

func login(t *testing.T, fixture *sessionFixture, client *http.Client, input session.LoginInput) response {
	t.Helper()
	return sendRequest(t, client, newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input)))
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

func (fixture *sessionFixture) postWithRefreshToken(t *testing.T, path, token string) response {
	t.Helper()
	return sendRequest(t, fixture.server.Client(), fixture.withCookie(t, path, refreshName, token))
}

func (fixture *sessionFixture) startSession(t *testing.T, userID int64, input session.LoginInput) sessionTokens {
	t.Helper()
	return fixture.wantSessionGrant(t, login(t, fixture, fixture.newClient(t), input), userID)
}

func (fixture *sessionFixture) post(t *testing.T, path string) response {
	t.Helper()
	return sendRequest(t, fixture.client, newRequest(t, fixture, http.MethodPost, path, ""))
}

func (fixture *sessionFixture) closedPool(t *testing.T) func(error) bool {
	t.Helper()
	fixture.pool.Close()
	_, cause := fixture.pool.Acquire(t.Context())
	if cause == nil {
		t.Fatal("closed pool accepted acquisition")
	}
	return func(err error) bool { return errors.Is(err, cause) }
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
		user := mocks.Verified(hash)
		user.Username = "other"
		user.Email = "other@example.test"
		return user
	})
}

type countingStore struct {
	session.Store
	transactions atomic.Int64
}

func (store *countingStore) InTransaction(ctx context.Context, work func(session.Tx) error) error {
	store.transactions.Add(1)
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

type failingBody struct {
	read bool
}

func (body *failingBody) Read([]byte) (int, error) {
	body.read = true
	return 0, io.ErrUnexpectedEOF
}

func (fixture *sessionFixture) attemptLogin(t *testing.T, input session.LoginInput) response {
	t.Helper()
	return serveRequest(fixture.handlers.Login(), newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input)))
}

func signedInFixture(t *testing.T) (*sessionFixture, int64, sessionTokens) {
	t.Helper()
	fixture, userID, input := verifiedFixture(t)
	return fixture, userID, fixture.startSession(t, userID, input)
}

func (fixture *sessionFixture) otherSession(t *testing.T) (int64, sessionTokens) {
	t.Helper()
	userID, input := fixture.seedOther(t)
	return userID, fixture.startSession(t, userID, input)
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

func (fixture *sessionFixture) failingLogin(t *testing.T) *http.Request {
	t.Helper()
	request := newRequest(t, fixture, http.MethodPost, loginPath, "")
	request.Body = io.NopCloser(new(failingBody))
	return request
}

func (fixture *sessionFixture) withoutErrorCallback(t *testing.T) *sessionhttp.Handlers {
	t.Helper()
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{
		Sessions: fixture.sessions, RefreshPath: refreshPath,
		Logger: slog.New(slog.NewJSONHandler(&fixture.logs, nil)),
	})
	must(t, err)
	return handlers
}

func (fixture *sessionFixture) authenticatedRequest(t *testing.T, path string) *http.Request {
	t.Helper()
	userID, input := fixture.seed(t, mocks.Verified)
	tokens := fixture.startSession(t, userID, input)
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

func (fixture *sessionFixture) closedPoolRequests(t *testing.T) map[string]*http.Request {
	t.Helper()
	userID, input := fixture.seed(t, mocks.Verified)
	tokens := fixture.startSession(t, userID, input)
	requests := map[string]*http.Request{
		"body read": fixture.failingLogin(t),
		"login":     newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input)),
		"lookup":    fixture.withCookie(t, protectedPath, accessName, tokens.access),
	}
	fixture.pool.Close()
	return requests
}

func (fixture *sessionFixture) replayRequest(t *testing.T, userID int64, token string) (*http.Request, cancelOnStatus) {
	t.Helper()
	fixture.wantRenewable(t, token, userID)
	fixture.exec(t, mocks.BlockTokenRevocation)
	fixture.resetReports()
	request := fixture.withCookie(t, refresh, refreshName, token)
	parent := context.WithValue(request.Context(), requestKey{}, userID)
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	return request.WithContext(ctx), cancelOnStatus{httptest.NewRecorder(), cancel}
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

func (fixture *sessionFixture) sessionWithCookies(t *testing.T, userID int64, input session.LoginInput, config sessionhttp.Config) sessionTokens {
	t.Helper()
	signedIn := login(t, fixture, fixture.newClient(t), input)
	return fixture.wantCookieGrant(t, signedIn, userID, config, time.Time{})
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
	fixture.wantSessionGrant(t, login(t, fixture, fixture.client, input), userID)
	return fixture, input
}

func (fixture *sessionFixture) charsetRequest(t *testing.T, path string) (*http.Request, *failingBody) {
	t.Helper()
	request := newRequest(t, fixture, http.MethodPost, path, "")
	request.Header.Set(contentType, jsonWithCharset)
	body := new(failingBody)
	request.Body = io.NopCloser(body)
	return request, body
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

func (fixture *sessionFixture) unsupportedRequest(t *testing.T, path, media string, input session.LoginInput) *http.Request {
	t.Helper()
	body := ""
	if path == loginPath {
		body = credentials(t, input)
	}
	request := newRequest(t, fixture, http.MethodPost, path, body)
	request.Header.Del(contentType)
	if media != "" {
		request.Header.Set(contentType, media)
	}

	return request
}

func (fixture *sessionFixture) paddedLogin(t *testing.T, limit int) (int64, string) {
	t.Helper()
	userID, input := fixture.seed(t, mocks.Verified)
	valid := credentials(t, input)
	return userID, valid + strings.Repeat(" ", limit-len(valid))
}

func twoSessions(t *testing.T) (*sessionFixture, int64, sessionTokens, sessionTokens) {
	t.Helper()
	fixture, userID, input := verifiedFixture(t)
	return fixture, userID, fixture.startSession(t, userID, input), fixture.startSession(t, userID, input)
}

func rememberedSession(t *testing.T) (*sessionFixture, int64, sessionTokens, time.Time) {
	t.Helper()
	fixture, userID, input := verifiedFixture(t)
	input.Remember = true
	expires := fixture.now().Add(rememberedLife)
	signedIn := login(t, fixture, fixture.client, input)
	return fixture, userID, fixture.wantCookieGrant(t, signedIn, userID, sessionhttp.Config{}, expires), expires
}

func trustedOriginFixture(t *testing.T) (*sessionFixture, int64, session.LoginInput) {
	t.Helper()
	origins := []string{trusted}
	fixture := newFixture(t, sessionhttp.Config{TrustedOrigins: origins})
	origins[0] = ""
	userID, input := fixture.seed(t, mocks.Verified)
	return fixture, userID, input
}

type userSession struct {
	userID int64
	tokens sessionTokens
}

func (fixture *sessionFixture) twoUsers(t *testing.T, config sessionhttp.Config) (userSession, userSession) {
	t.Helper()
	userID, input := fixture.seed(t, mocks.Verified)
	otherID, otherInput := fixture.seedOther(t)
	first := fixture.sessionWithCookies(t, userID, input, config)
	second := fixture.sessionWithCookies(t, otherID, otherInput, config)
	return userSession{userID, first}, userSession{otherID, second}
}
