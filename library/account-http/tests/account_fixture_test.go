package accounthttptests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	accounthttp "github.com/dahl-jar/go-auth/library/account-http"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

const (
	accessName           = "account-access"
	refreshName          = "account-refresh"
	refreshPath          = "/auth/"
	minimumLength        = 8
	verificationAttempts = 6
	jsonType             = "application/json"
)

type accountFixture struct {
	*credentialstest.Fixture
	handlers     *accounthttp.Handlers
	registration *registrationtest.Fixture
	store        registrationtest.Store
	logs         bytes.Buffer
	causes       []error
	peer         int
}

func newFixture(t *testing.T) *accountFixture {
	t.Helper()
	fixture := &accountFixture{Fixture: credentialstest.NewFixture(t)}
	fixture.Seed(t)
	config := testsetup.FastPasswordConfig()
	config.WriteBcrypt = true
	passwords := testsetup.NewPasswordHasher(t, config)
	policy := testsetup.NewPasswordPolicy(t, password.PolicyConfig{MinLength: minimumLength})
	fixture.Reset.Policy, fixture.Change.Policy = policy, policy
	fixture.Reset.Passwords, fixture.Change.Passwords = passwords, passwords
	store := postgresstore.NewRegistrationStore(fixture.Pool)
	fixture.registration = &registrationtest.Fixture{
		Pool: fixture.Pool, Clock: fixture.Clock,
		Signup:       signup.Config{Store: store, TokenHashKey: fixture.HashKey, TokenSealKeys: fixture.SealKeys, MinDuration: time.Millisecond, Now: fixture.Clock.Now, Logger: fixture.Reset.Logger},
		Verification: verification.Config{Store: store, TokenHashKey: fixture.HashKey, Policy: policy, Passwords: passwords, MaxVerifyAttempts: verificationAttempts, Now: fixture.Clock.Now, Logger: fixture.Reset.Logger},
	}
	fixture.handlers = fixture.buildHandlers(t)
	return fixture
}

func (fixture *accountFixture) buildHandlers(t *testing.T) *accounthttp.Handlers {
	t.Helper()
	sessions, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: fixture.Sessions, AccessCookieName: accessName, RefreshCookieName: refreshName, RefreshPath: refreshPath, SameSite: http.SameSiteLaxMode})
	testlogs.Must(t, err)
	limits, err := ratelimit.NewService(ratelimit.Config{Store: postgresstore.NewRateLimitStore(fixture.Pool), Now: fixture.Clock.Now, Logger: fixture.Reset.Logger})
	testlogs.Must(t, err)
	remove, err := deletion.NewService(deletion.Config{Store: postgresstore.NewDeletionStore(fixture.Pool), Passwords: fixture.Reset.Passwords, Now: fixture.Clock.Now, Logger: fixture.Reset.Logger})
	testlogs.Must(t, err)
	handlers, err := accounthttp.NewHandlers(accounthttp.Config{
		Sessions: sessions, Limits: limits, Signup: fixture.registration.NewSignup(t, &fixture.store),
		Verification: fixture.registration.NewVerification(t, &fixture.store), Reset: fixture.ResetService(t), Change: fixture.ChangeService(t), Deletion: remove, Policy: fixture.Reset.Policy,
		Logger:  testlogs.NewJSONLogger(&fixture.logs, slog.LevelDebug),
		OnError: func(_ context.Context, err error) { fixture.causes = append(fixture.causes, err) },
	})
	testlogs.Must(t, err)
	return handlers
}

func serve(handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	writer := httptest.NewRecorder()
	handler.ServeHTTP(writer, request)
	return writer
}

func serveRequests(handler http.Handler, count int, build func() *http.Request) []*httptest.ResponseRecorder {
	responses := make([]*httptest.ResponseRecorder, count)
	for i := range count {
		responses[i] = serve(handler, build())
	}
	return responses
}

func (fixture *accountFixture) send(ctx context.Context, handler http.Handler, method, body string, refresh ...string) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(ctx, method, refreshPath, strings.NewReader(body))
	request.Header.Set("Content-Type", jsonType)
	fixture.peer++
	request.RemoteAddr = fmt.Sprintf("192.0.2.%d:443", fixture.peer)
	if method == http.MethodPut || method == http.MethodDelete {
		request.AddCookie(&http.Cookie{Name: accessName, Value: fixture.Caller.AccessToken})
	}
	if method == http.MethodDelete {
		request.ContentLength = -1
	}
	for _, token := range refresh {
		request.AddCookie(&http.Cookie{Name: refreshName, Value: token})
	}
	return serve(handler, request)
}

func (fixture *accountFixture) verificationLink(t *testing.T) string {
	t.Helper()
	before := fixture.registration.Read(t)
	body := fmt.Sprintf(`{"email":"new%d@example.com"}`, fixture.peer)
	response := fixture.send(t.Context(), fixture.handlers.Register(), http.MethodPost, body)
	wantEmpty(t, response)
	mail := fixture.registration.Read(t).NewMail(t, before, len(before.Mail))
	return fixture.registration.Raw(t, mail)
}

func (fixture *accountFixture) verify(t *testing.T, token, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"token":%q,"username":%q,"password":%q}`, token, username, password)
	return fixture.send(t.Context(), fixture.handlers.VerifyEmail(), http.MethodPost, body)
}

func (fixture *accountFixture) requireExhaustedLink(t *testing.T) string {
	t.Helper()
	token := fixture.verificationLink(t)
	for range verificationAttempts {
		response := fixture.verify(t, token, "!", validPassword)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("exhaust setup status = %d, want %d", response.Code, http.StatusBadRequest)
		}
	}
	return token
}

func (fixture *accountFixture) wantFailure(t *testing.T, action string, failure error) {
	t.Helper()
	testlogs.WantLines(t, fixture.logs.Bytes(), testlogs.InOrder, testlogs.Line{"level": "ERROR", "msg": "request failed", "action": action})
	if len(fixture.causes) != 1 || !errors.Is(fixture.causes[0], failure) {
		t.Fatal("expected transaction cause once")
	}
}

func wantProblem(t *testing.T, response *httptest.ResponseRecorder, status int, detail string) {
	t.Helper()
	var problem struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}
	if response.Code != status {
		t.Fatalf("status = %d, want %d (%s)", response.Code, status, detail)
	}
	testlogs.Must(t, json.Unmarshal(response.Body.Bytes(), &problem))
	if problem.Type != "about:blank" || problem.Title != http.StatusText(status) || problem.Status != status || problem.Detail != detail {
		t.Fatalf("problem = %+v, want %d %s", problem, status, detail)
	}
	wantProblemHeaders(t, response.Header(), status)
}

func wantProblemHeaders(t *testing.T, header http.Header, status int) {
	t.Helper()
	if header.Get("Content-Type") != "application/problem+json" || header.Get("Cache-Control") != "no-store" || len(header.Values("Set-Cookie")) != 0 {
		t.Fatal("expected a non-cacheable problem without cookie changes")
	}
	if status == http.StatusUnauthorized && header.Get("WWW-Authenticate") != "Session" {
		t.Fatal("missing session challenge")
	}
}

func wantEmpty(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || len(response.Header()) != 0 {
		t.Fatalf("expected bare 204, got %d with %d headers and %d bytes", response.Code, len(response.Header()), response.Body.Len())
	}
}

func wantExpired(t *testing.T, writer *httptest.ResponseRecorder) {
	t.Helper()
	response := writer.Result()
	defer response.Body.Close()
	paths := map[string]string{accessName: "/", refreshName: refreshPath}
	if response.StatusCode != http.StatusNoContent || writer.Body.Len() != 0 || len(response.Cookies()) != len(paths) {
		t.Fatalf("expected empty 204 with both cookies, got %d and %d cookies", response.StatusCode, len(response.Cookies()))
	}
	wantCookieExpiry(t, response.Cookies(), paths)
}

func wantCookieExpiry(t *testing.T, cookies []*http.Cookie, paths map[string]string) {
	t.Helper()
	for _, cookie := range cookies {
		path, ok := paths[cookie.Name]
		if !ok || cookie.Path != path || cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("incorrect expiry for %q", cookie.Name)
		}
		delete(paths, cookie.Name)
	}
}

func (fixture *accountFixture) requestMailOverDay(t *testing.T, handler http.Handler, body string) []bool {
	t.Helper()
	const cooldown = registrationtest.Cooldown
	const day = 24 * time.Hour
	start := fixture.Clock.Now()
	var previous int64
	var queued []bool
	for _, elapsed := range []time.Duration{0, 0, cooldown, 2 * cooldown, 3 * cooldown, 4 * cooldown, 5 * cooldown, day} {
		fixture.Clock.Set(start.Add(elapsed))
		wantEmpty(t, fixture.send(t.Context(), handler, http.MethodPost, body))
		mail := fixture.registration.Read(t).Mail
		if len(mail) == 0 {
			t.Fatal("missing account mail")
		}
		latest := mail[len(mail)-1].ID
		queued = append(queued, latest != previous)
		previous = latest
	}
	return queued
}
