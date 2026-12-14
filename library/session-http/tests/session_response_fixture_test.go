package sessionhttptests

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

const (
	accessName      = "__Host-access"
	refreshName     = "__Secure-refresh"
	jsonType        = "application/json"
	jsonWithCharset = jsonType + "; charset=utf-8"
	invalid         = "Invalid credentials"
	required        = "Authentication required"
	unexpected      = "An unexpected error occurred"
	trusted         = "https://app.example.test"
	setCookie       = "Set-Cookie"
	contentType     = "Content-Type"
	challenge       = "WWW-Authenticate"
	cookieCount     = 2
)

type response struct {
	status int
	header http.Header
	body   []byte
}

func wantHeader(t *testing.T, got response, name string, values ...string) {
	t.Helper()
	if !slices.Equal(got.header.Values(name), values) {
		t.Fatalf("unexpected %s header", name)
	}
}

func wantJSON(t *testing.T, got response, status int, media, body string) {
	t.Helper()
	if got.status != status {
		t.Fatalf("status %d, want %d", got.status, status)
	}
	wantHeader(t, got, contentType, media)
	wantHeader(t, got, "Cache-Control", "no-store")
	var compact bytes.Buffer
	must(t, json.Compact(&compact, got.body))
	if compact.String() != body {
		t.Fatalf("unexpected JSON for status %d", status)
	}
	if status == http.StatusUnauthorized {
		wantHeader(t, got, challenge, "Session")
	} else {
		wantHeader(t, got, challenge)
	}
}

func wantProblem(t *testing.T, got response, status int, detail string, clearing *sessionhttp.Config) {
	t.Helper()
	for key := range got.header {
		switch key {
		case contentType, "Cache-Control", http.CanonicalHeaderKey(challenge), setCookie, "Date", "Content-Length":
		case "Allow":
			if status != http.StatusMethodNotAllowed {
				t.Fatal("unexpected Allow header")
			}
		default:
			t.Fatalf("unexpected problem header %s", key)
		}
	}
	body := fmt.Sprintf(`{"type":"about:blank","title":%q,"status":%d,"detail":%q}`, http.StatusText(status), status, detail)
	wantJSON(t, got, status, "application/problem+json", body)
	if clearing == nil {
		wantHeader(t, got, setCookie)
		return
	}
	wantCookies(t, got, *clearing, time.Time{})
}

func wantGrant(t *testing.T, got response, userID int64) {
	t.Helper()
	wantJSON(t, got, http.StatusOK, jsonType, fmt.Sprintf(`{"userId":%d}`, userID))
}

type sessionTokens struct{ access, refreshToken string }

func (fixture *sessionFixture) wantCookieGrant(t *testing.T, got response, userID int64, config sessionhttp.Config, expires time.Time) sessionTokens {
	t.Helper()
	wantGrant(t, got, userID)
	access, refreshToken := wantCookies(t, got, config, expires)
	owner, err := fixture.sessions.CheckAccessToken(t.Context(), access)
	must(t, err)
	if owner != userID {
		t.Fatal("wrong access token owner")
	}
	return sessionTokens{access, refreshToken}
}

func (fixture *sessionFixture) wantSessionGrant(t *testing.T, got response, userID int64) sessionTokens {
	t.Helper()
	return fixture.wantCookieGrant(t, got, userID, sessionhttp.Config{}, time.Time{})
}

func wantLogout(t *testing.T, got response, config sessionhttp.Config) {
	t.Helper()
	if got.status != http.StatusNoContent || len(got.body) != 0 {
		t.Fatalf("expected empty logout response, status %d", got.status)
	}
	wantCookies(t, got, config, time.Time{})
}

func cookieDefaults(config sessionhttp.Config) sessionhttp.Config {
	if config.AccessCookieName == "" {
		config.AccessCookieName = accessName
	}
	if config.RefreshCookieName == "" {
		config.RefreshCookieName = refreshName
	}
	if config.RefreshPath == "" {
		config.RefreshPath = refreshPath
	}
	if config.SameSite == 0 {
		config.SameSite = http.SameSiteStrictMode
	}
	return config
}

func secureCookie(cookie *http.Cookie, mode http.SameSite) bool {
	return cookie.Secure && cookie.HttpOnly && cookie.SameSite == mode && cookie.Domain == ""
}

func wantCookies(t *testing.T, got response, config sessionhttp.Config, expires time.Time) (access, refresh string) {
	t.Helper()
	config = cookieDefaults(config)
	lines := got.header.Values(setCookie)
	if len(lines) != cookieCount {
		t.Fatalf("got %d cookies, want two", len(lines))
	}
	paths := map[string]string{config.AccessCookieName: "/", config.RefreshCookieName: config.RefreshPath}
	for _, line := range lines {
		cookie, err := http.ParseSetCookie(line)
		must(t, err)
		path, ok := paths[cookie.Name]
		if !ok || cookie.Path != path || !secureCookie(cookie, config.SameSite) {
			t.Fatal("wrong cookie name, path or flags")
		}
		delete(paths, cookie.Name)
		wantLifetime(t, cookie, got.status, expires)
		if cookie.Name == config.AccessCookieName {
			access = cookie.Value
		} else {
			refresh = cookie.Value
		}
	}
	if got.status == http.StatusOK {
		wantPrivateTokens(t, got, access, refresh)
	}
	return access, refresh
}

func wantPrivateTokens(t *testing.T, got response, access, refreshToken string) {
	t.Helper()
	encoded := headerBytes(t, got)
	for _, token := range []string{access, refreshToken} {
		if bytes.Count(encoded, []byte(token)) != 1 || bytes.Contains(got.body, []byte(token)) {
			t.Fatal("token outside its own cookie")
		}
	}
}

func cookieAttributes(t *testing.T, cookie *http.Cookie) map[string]string {
	t.Helper()
	attributes := make(map[string]string)
	for _, part := range strings.Split(cookie.Raw, ";")[1:] {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, duplicate := attributes[name]; duplicate || name == "domain" {
			t.Fatal("unexpected cookie attribute")
		}
		attributes[name] = value
	}
	return attributes
}

func wantLifetime(t *testing.T, cookie *http.Cookie, status int, expires time.Time) {
	t.Helper()
	attributes := cookieAttributes(t, cookie)
	age, hasAge := attributes["max-age"]
	if status == http.StatusNoContent || status == http.StatusUnauthorized {
		if cookie.Value != "" || age != "0" || cookie.MaxAge >= 0 {
			t.Fatal("cookie not cleared")
		}
		return
	}
	_, hasExpiry := attributes["expires"]
	if cookie.Value == "" || hasAge || hasExpiry == expires.IsZero() || !cookie.Expires.Equal(expires) {
		t.Fatal("unexpected issued cookie lifetime or empty value")
	}
}

func (fixture *sessionFixture) resetReports() {
	fixture.logs.Reset()
	fixture.causes = nil
	fixture.errorContext = nil
}

func (fixture *sessionFixture) wantQuiet(t *testing.T) {
	t.Helper()
	if fixture.logs.Len() != 0 || len(fixture.causes) != 0 {
		t.Fatal("unexpected log or error callback")
	}
}

func (fixture *sessionFixture) wantLog(t *testing.T, level, message, key, value string) {
	t.Helper()
	const fields = 4
	var entry map[string]string
	must(t, json.Unmarshal(fixture.logs.Bytes(), &entry))
	if len(entry) != fields || entry["time"] == "" || entry["level"] != level || entry["msg"] != message || entry[key] != value {
		t.Fatal("expected one sanitized log entry")
	}
}

func (fixture *sessionFixture) wantFailure(t *testing.T, route string, match func(error) bool) {
	t.Helper()
	fixture.wantLog(t, "ERROR", "request failed", "route", route)
	if len(fixture.causes) != 1 || !match(fixture.causes[0]) {
		t.Fatal("expected one callback with original cause")
	}
}

func (fixture *sessionFixture) wantJar(t *testing.T, path string, want map[string]string) {
	t.Helper()
	request := newRequest(t, fixture, http.MethodGet, path, "")
	cookies := fixture.client.Jar.Cookies(request.URL)
	if len(cookies) != len(want) {
		t.Fatalf("unexpected cookie count on %s", path)
	}
	for _, cookie := range cookies {
		if value, ok := want[cookie.Name]; !ok || cookie.Value != value {
			t.Fatalf("unexpected cookie on %s", path)
		}
		delete(want, cookie.Name)
	}
}

func wantRotation(t *testing.T, first, next sessionTokens) {
	t.Helper()
	if first.access == next.access || first.refreshToken == next.refreshToken {
		t.Fatal("rotation reused a token")
	}
}

func blockedRevocation(err error) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	return ok && postgresError.ConstraintName == "no_revoke"
}

func headerBytes(t *testing.T, got response) []byte {
	t.Helper()
	var encoded bytes.Buffer
	must(t, got.header.Write(&encoded))
	return encoded.Bytes()
}

func wantSameResponse(t *testing.T, got, want response) {
	t.Helper()
	if !bytes.Equal(headerBytes(t, got), headerBytes(t, want)) || !bytes.Equal(got.body, want.body) {
		t.Fatal("login responses differ")
	}
}

func (fixture *sessionFixture) wantNoSessions(t *testing.T) {
	t.Helper()
	rows, err := fixture.pool.Query(t.Context(), mocks.ReadRefreshTokenIDs)
	must(t, err)
	defer rows.Close()
	if rows.Next() {
		t.Fatal("failed login created a session")
	}
	must(t, rows.Err())
}

func (fixture *sessionFixture) wantInvalidRefresh(t *testing.T, got response) {
	t.Helper()
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	fixture.wantQuiet(t)
}

func (fixture *sessionFixture) wantRevoked(t *testing.T, token string) {
	t.Helper()
	fixture.wantInvalidRefresh(t, fixture.postWithRefreshToken(t, refresh, token))
}

func (fixture *sessionFixture) wantRenewable(t *testing.T, token string, userID int64) {
	t.Helper()
	fixture.wantSessionGrant(t, fixture.postWithRefreshToken(t, refresh, token), userID)
}

func (fixture *sessionFixture) wantHiddenFailure(t *testing.T, got response, route string, match func(error) bool) {
	t.Helper()
	wantProblem(t, got, http.StatusInternalServerError, unexpected, nil)
	if fixture.calls.Load() != 0 {
		t.Fatal("failed request reached protected code")
	}
	fixture.wantFailure(t, route, match)
	if fixture.errorContext.Value(requestKey{}) != route {
		t.Fatal("error callback lost request value")
	}
}

func (fixture *sessionFixture) wantCancelled(t *testing.T, got response) {
	t.Helper()
	if len(got.body) != 0 || len(got.header) != 0 || fixture.calls.Load() != 0 {
		t.Fatal("cancelled request wrote a response or reached next")
	}
	fixture.wantQuiet(t)
}

func (fixture *sessionFixture) wantReplayFailure(t *testing.T, writer cancelOnStatus, userID int64) {
	t.Helper()
	got := response{writer.Code, writer.Header(), writer.Body.Bytes()}
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	fixture.wantFailure(t, "refresh", func(err error) bool { return errors.Is(err, session.ErrInvalidRefreshToken) && blockedRevocation(err) })
	if fixture.errorContext.Value(requestKey{}) != userID {
		t.Fatal("replay callback lost request value")
	}
	if fixture.errorContext.Err() != nil {
		t.Fatal("replay callback inherited cancellation")
	}
}

func (fixture *sessionFixture) wantTransactions(t *testing.T, want int64) {
	t.Helper()
	if got := fixture.store.transactions.Load(); got != want {
		t.Fatalf("got %d transactions, want %d", got, want)
	}
}

func wantMountPanic(t *testing.T, got any, want string) {
	t.Helper()
	if got != want {
		t.Errorf("mount panic = %v, want %q", got, want)
	}
}

func (fixture *sessionFixture) wantRefusal(t *testing.T, got response, reason string) {
	t.Helper()
	wantProblem(t, got, http.StatusUnauthorized, required, nil)
	fixture.wantLog(t, "DEBUG", "refused request", "reason", reason)
	if len(fixture.causes) != 0 || fixture.calls.Load() != 0 {
		t.Fatal("refusal reached callback or protected handler")
	}
}

func wantUserPassed(t *testing.T, got response, next *recordingHandler, userID int64, parentValue any) {
	t.Helper()
	if got.status != http.StatusNoContent || next.calls != 1 {
		t.Fatalf("status %d after %d calls, want 204 after one call", got.status, next.calls)
	}
	if !next.hasUser || next.userID != userID || next.parentValue != parentValue {
		t.Fatal("next handler lost the verified user ID or the parent value")
	}
}

func wantNoUser(t *testing.T, request *http.Request) {
	t.Helper()
	if userID, ok := sessionhttp.UserID(request.Context()); ok || userID != 0 {
		t.Fatal("unexpected user ID in the request context")
	}
}

func (fixture *sessionFixture) wantProtectedUser(t *testing.T, got response, userID int64) {
	t.Helper()
	if fixture.calls.Load() != 1 || got.status != http.StatusOK || string(got.body) != strconv.FormatInt(userID, userIDBase) {
		t.Fatal("protected handler did not receive the verified user once")
	}
}

func wantUnreadBody(t *testing.T, body *failingBody) {
	t.Helper()
	if body.read {
		t.Fatal("handler read a body it does not use")
	}
}

func (fixture *sessionFixture) wantRememberedRotations(t *testing.T, userID int64, expires time.Time, first sessionTokens, rotated, renewed response) {
	t.Helper()
	next := fixture.wantCookieGrant(t, rotated, userID, sessionhttp.Config{}, expires)
	last := fixture.wantCookieGrant(t, renewed, userID, sessionhttp.Config{}, expires)
	wantRotation(t, first, next)
	wantRotation(t, next, last)
}

func (fixture *sessionFixture) wantBothRenewable(t *testing.T, config sessionhttp.Config, first, second userSession) {
	t.Helper()
	for _, user := range []userSession{first, second} {
		renewed := fixture.postWithRefreshToken(t, refresh, user.tokens.refreshToken)
		fixture.wantCookieGrant(t, renewed, user.userID, config, time.Time{})
	}
}

func (fixture *sessionFixture) wantCrossSiteDenied(t *testing.T, denied response) {
	t.Helper()
	wantProblem(t, denied, http.StatusForbidden, "Cross-origin request refused", nil)
	fixture.wantQuiet(t)
	if fixture.calls.Load() != 0 {
		t.Fatal("cross-site request reached protected code")
	}
}
