package accounthttptests

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	accounthttp "github.com/dahl-jar/go-auth/library/account-http"
	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	authentication = "Authentication required"
	malformed      = "Malformed request body"
	wrongPassword  = "Current password is incorrect"
	shortPassword  = "Password must be at least 8 characters"
	invalidLink    = "Invalid or expired link"
	validPassword  = "K9-qV7!z"
)

func TestShouldLimitAccountRequestsAfterOriginAndJSON(t *testing.T) {
	handlers := newFixture(t).handlers
	for _, tc := range []struct {
		name, method string
		handler      http.Handler
		capacity     int
		retry        string
		status       int
		detail       string
	}{
		{"register", http.MethodPost, handlers.Register(), 5, "60", 400, malformed},
		{"verify-email", http.MethodPost, handlers.VerifyEmail(), 5, "60", 400, malformed},
		{"forgot-password", http.MethodPost, handlers.ForgotPassword(), 3, "300", 400, malformed},
		{"reset-password", http.MethodPost, handlers.ResetPassword(), 5, "60", 400, malformed},
		{"password", http.MethodPut, handlers.ChangePassword(), 5, "60", 401, authentication},
		{"profile", http.MethodDelete, handlers.DeleteAccount(), 5, "60", 401, authentication},
	} {
		t.Run("should return 429 after the limit for "+tc.name, func(t *testing.T) {
			request := func(method, media string) *http.Request {
				request := httptest.NewRequestWithContext(t.Context(), method, refreshPath+tc.name, nil)
				request.Header.Set("Content-Type", media)
				return request
			}
			crossSite := request(tc.method, "text/plain")
			crossSite.Header.Set("Sec-Fetch-Site", "cross-site")

			forbidden := serve(tc.handler, crossSite)
			wrongMethod := serve(tc.handler, request(http.MethodPatch, "text/plain"))
			wrongMedia := serve(tc.handler, request(tc.method, "text/plain"))
			allowed := serveRequests(tc.handler, tc.capacity, func() *http.Request { return request(tc.method, jsonType) })
			limited := serve(tc.handler, request(tc.method, jsonType))

			wantProblem(t, forbidden, 403, "Cross-origin request refused")
			wantProblem(t, wrongMethod, 405, "Method not allowed")
			if wrongMethod.Header().Get("Allow") != tc.method {
				t.Fatalf("expected Allow: %s", tc.method)
			}
			wantProblem(t, wrongMedia, 415, "Unsupported media type")
			for _, response := range allowed {
				wantProblem(t, response, tc.status, tc.detail)
			}
			wantProblem(t, limited, 429, "Too many requests")
			if limited.Header().Get("Retry-After") != tc.retry {
				t.Fatalf("expected Retry-After: %s", tc.retry)
			}
		})
	}
}

func TestShouldHideAccountState(t *testing.T) {
	fixture := newFixture(t)
	fixture.registration.Exec(t, registrationtest.DeleteAccount, credentialstest.OtherEmail, fixture.Clock.Now())
	failure := errors.New("private transaction error")
	fail := func(context.Context) error { return failure }
	for _, tc := range []struct {
		action  string
		handler http.Handler
		inject  func()
	}{
		{"signup", fixture.handlers.Register(), func() { fixture.store.BeforeTransaction = fail }},
		{"reset_request", fixture.handlers.ForgotPassword(), func() { fixture.Pause(fail, nil, nil) }},
	} {
		t.Run("should hide account state for "+tc.action, func(t *testing.T) {
			fixture.logs.Reset()
			fixture.causes = nil
			send := func(email string) *httptest.ResponseRecorder {
				return fixture.send(t.Context(), tc.handler, http.MethodPost, fmt.Sprintf(`{"email":%q}`, email))
			}

			invalid := send("broken")
			known := send(credentialstest.OwnerEmail)
			unknown := send("unknown@example.com")
			deleted := send(credentialstest.OtherEmail)
			tc.inject()
			failed := send("fault@example.com")

			wantProblem(t, invalid, 400, "Invalid email address")
			for _, response := range []*httptest.ResponseRecorder{known, unknown, deleted, failed} {
				wantEmpty(t, response)
			}
			fixture.wantFailure(t, tc.action, failure)
		})
	}
}

func TestShouldExplainRejectedLinksAndPasswords(t *testing.T) {
	fixture := newFixture(t)
	failure := errors.New("private verification error")
	fail := func(context.Context) error { return failure }
	for _, tc := range []struct {
		name, username, password string
		inject                   func()
		status                   int
		detail                   string
	}{
		{"an invalid username", "!", validPassword, nil, 400, "Username must be 3 to 50 letters, digits, dots, underscores or hyphens"},
		{"a taken username", credentialstest.OwnerName, validPassword, nil, 409, "Username already taken"},
		{"a common password", "newuser", "password", nil, 400, "Password is too common"},
		{"a short password", "newuser", "short", nil, 400, shortPassword},
		{"a password over the bcrypt limit", "newuser", strings.Repeat("x", 73), nil, 400, "Password exceeds 72-byte limit"},
		{"a password over the character limit", "newuser", strings.Repeat("x", 129), nil, 400, "Password is too long"},
		{"a store error", "newuser", validPassword, func() { fixture.store.BeforeTransaction = fail }, 500, "An unexpected error occurred"},
	} {
		t.Run("should reject verification with "+tc.name, func(t *testing.T) {
			t.Cleanup(func() { fixture.store.BeforeTransaction = nil })
			token := fixture.verificationLink(t)
			fixture.logs.Reset()
			fixture.causes = nil
			if tc.inject != nil {
				tc.inject()
			}

			response := fixture.verify(t, token, tc.username, tc.password)

			wantProblem(t, response, tc.status, tc.detail)
			if tc.inject != nil {
				fixture.wantFailure(t, "verification", failure)
			}
		})
	}
	t.Run("should reject verification after max attempts", func(t *testing.T) {
		token := fixture.requireExhaustedLink(t)

		response := fixture.verify(t, token, "newuser", validPassword)

		wantProblem(t, response, 400, invalidLink)
	})
	t.Run("should create account with a valid link", func(t *testing.T) {
		token := fixture.verificationLink(t)

		response := fixture.verify(t, token, "newuser", validPassword)

		wantEmpty(t, response)
	})
}

func TestShouldKeepOnlyTheChangingSession(t *testing.T) {
	fixture := newFixture(t)
	refresh := fixture.Caller.RefreshToken
	change := func(current, next string, cookies ...string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, current, next)
		return fixture.send(t.Context(), fixture.handlers.ChangePassword(), http.MethodPut, body, cookies...)
	}

	missing := change(fixture.Old, fixture.New)
	empty := change(fixture.Old, fixture.New, "")
	duplicate := change(fixture.Old, fixture.New, refresh, refresh)
	wrong := change("wrong", fixture.New, refresh)
	same := change(fixture.Old, fixture.Old, refresh)
	changed := change(fixture.Old, fixture.New, refresh)
	caller, err := fixture.Sessions.Refresh(t.Context(), refresh)
	_, secondErr := fixture.Sessions.Refresh(t.Context(), fixture.Second.RefreshToken)

	for _, response := range []*httptest.ResponseRecorder{missing, empty, duplicate} {
		wantProblem(t, response, 401, authentication)
	}
	wantProblem(t, wrong, 400, wrongPassword)
	wantProblem(t, same, 400, "New password must differ from the current password")
	wantEmpty(t, changed)
	testlogs.Must(t, err)
	if caller.UserID != fixture.UserID {
		t.Fatal("caller refreshed another account")
	}
	testlogs.WantError(t, secondErr, session.ErrInvalidRefreshToken)

	t.Run("should reject a deleted user with a live access cookie", func(t *testing.T) {
		fixture.Caller = fixture.Other
		fixture.Pause(func(ctx context.Context) error {
			_, deleteErr := fixture.Pool.Exec(ctx, registrationtest.DeleteAccount, credentialstest.OtherEmail, fixture.Clock.Now())
			return deleteErr
		}, nil, nil)
		t.Cleanup(func() { fixture.Pause(nil, nil, nil) })

		deleted := change(fixture.Old, fixture.New, fixture.Other.RefreshToken)

		wantProblem(t, deleted, 401, authentication)
	})
}

func TestShouldExpireBothCookies(t *testing.T) {
	fixture := newFixture(t)
	token := fixture.Link(t, credentialstest.OtherEmail)
	reset := func(link, password string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"token":%q,"newPassword":%q}`, link, password)
		return fixture.send(t.Context(), fixture.handlers.ResetPassword(), http.MethodPost, body)
	}
	remove := func(body string) *httptest.ResponseRecorder {
		return fixture.send(t.Context(), fixture.handlers.DeleteAccount(), http.MethodDelete, body)
	}

	invalid := reset("wrong", fixture.New)
	short := reset(token, "short")
	changed := reset(token, fixture.New)
	wrong := remove(`{"currentPassword":"wrong"}`)
	injected := remove(fmt.Sprintf(`{"currentPassword":%q,"userID":%d}`, fixture.Old, fixture.OtherID))
	deleted := remove(fmt.Sprintf(`{"currentPassword":%q}`, fixture.Old))

	wantProblem(t, invalid, 400, invalidLink)
	wantProblem(t, short, 400, shortPassword)
	wantExpired(t, changed)
	wantProblem(t, wrong, 400, wrongPassword)
	wantProblem(t, injected, 400, malformed)
	wantExpired(t, deleted)
}

func TestShouldLimitDailyAccountMail(t *testing.T) {
	for _, tc := range []struct {
		name, email string
		handler     func(*accounthttp.Handlers) http.Handler
	}{
		{"should limit signup to five messages and refill after a day", "new@example.com", (*accounthttp.Handlers).Register},
		{"should limit reset to five messages and refill after a day", credentialstest.OwnerEmail, (*accounthttp.Handlers).ForgotPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFixture(t)
			handler := tc.handler(fixture.handlers)
			body := fmt.Sprintf(`{"email":%q}`, tc.email)

			queued := fixture.requestMailOverDay(t, handler, body)

			want := []bool{true, false, true, true, true, true, false, true}
			if !slices.Equal(queued, want) {
				t.Fatalf("mail queued = %v, want %v", queued, want)
			}
		})
	}
}
