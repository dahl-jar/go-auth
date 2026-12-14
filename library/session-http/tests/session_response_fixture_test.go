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
	accessName  = "__Host-access"
	refreshName = "__Secure-refresh"
	jsonType    = "application/json"
	invalid     = "Invalid credentials"
	required    = "Authentication required"
	unexpected  = "An unexpected error occurred"
	trusted     = "https://app.example.test"
	setCookie   = "Set-Cookie"
	contentType = "Content-Type"
	challenge   = "WWW-Authenticate"
	cookieCount = 2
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

func wantGrant(t *testing.T, got response, id int64) {
	t.Helper()
	wantJSON(t, got, http.StatusOK, jsonType, fmt.Sprintf(`{"userId":%d}`, id))
}

type sessionTokens struct{ access, refreshToken string }

func (f *fixture) wantCookieGrant(t *testing.T, got response, id int64, config sessionhttp.Config, expires time.Time) sessionTokens {
	t.Helper()
	wantGrant(t, got, id)
	access, refreshToken := wantCookies(t, got, config, expires)
	owner, err := f.sessions.CheckAccessToken(t.Context(), access)
	must(t, err)
	if owner != id {
		t.Fatal("wrong access token owner")
	}
	return sessionTokens{access, refreshToken}
}

func (f *fixture) wantSessionGrant(t *testing.T, got response, id int64) sessionTokens {
	t.Helper()
	return f.wantCookieGrant(t, got, id, sessionhttp.Config{}, time.Time{})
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

func secureCookie(c *http.Cookie, mode http.SameSite) bool {
	return c.Secure && c.HttpOnly && c.SameSite == mode && c.Domain == ""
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
		c, err := http.ParseSetCookie(line)
		must(t, err)
		path, ok := paths[c.Name]
		if !ok || c.Path != path || !secureCookie(c, config.SameSite) {
			t.Fatal("wrong cookie name, path or flags")
		}
		delete(paths, c.Name)
		wantLifetime(t, c, got.status, expires)
		if c.Name == config.AccessCookieName {
			access = c.Value
		} else {
			refresh = c.Value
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

func cookieAttributes(t *testing.T, c *http.Cookie) map[string]string {
	t.Helper()
	attrs := make(map[string]string)
	for _, part := range strings.Split(c.Raw, ";")[1:] {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, dup := attrs[name]; dup || name == "domain" {
			t.Fatal("unexpected cookie attribute")
		}
		attrs[name] = value
	}
	return attrs
}

func wantLifetime(t *testing.T, c *http.Cookie, status int, expires time.Time) {
	t.Helper()
	attrs := cookieAttributes(t, c)
	age, hasAge := attrs["max-age"]
	if status == http.StatusNoContent || status == http.StatusUnauthorized {
		if c.Value != "" || age != "0" || c.MaxAge >= 0 {
			t.Fatal("cookie not cleared")
		}
		return
	}
	_, hasExpiry := attrs["expires"]
	if c.Value == "" || hasAge || hasExpiry == expires.IsZero() || !c.Expires.Equal(expires) {
		t.Fatal("unexpected issued cookie lifetime or empty value")
	}
}

func (f *fixture) resetReports() {
	f.logs.Reset()
	f.causes = nil
	f.errorContext = nil
}

func (f *fixture) wantQuiet(t *testing.T) {
	t.Helper()
	if f.logs.Len() != 0 || len(f.causes) != 0 {
		t.Fatal("unexpected log or error callback")
	}
}

func (f *fixture) wantLog(t *testing.T, level, message, key, value string) {
	t.Helper()
	const fields = 4
	var entry map[string]string
	must(t, json.Unmarshal(f.logs.Bytes(), &entry))
	if len(entry) != fields || entry["time"] == "" || entry["level"] != level || entry["msg"] != message || entry[key] != value {
		t.Fatal("expected one sanitized log entry")
	}
}

func (f *fixture) wantFailure(t *testing.T, route string, match func(error) bool) {
	t.Helper()
	f.wantLog(t, "ERROR", "request failed", "route", route)
	if len(f.causes) != 1 || !match(f.causes[0]) {
		t.Fatal("expected one callback with original cause")
	}
}

func (f *fixture) wantJar(t *testing.T, path string, want map[string]string) {
	t.Helper()
	req := request(t, f, http.MethodGet, path, "")
	cookies := f.client.Jar.Cookies(req.URL)
	if len(cookies) != len(want) {
		t.Fatalf("unexpected cookie count on %s", path)
	}
	for _, c := range cookies {
		if value, ok := want[c.Name]; !ok || c.Value != value {
			t.Fatalf("unexpected cookie on %s", path)
		}
		delete(want, c.Name)
	}
}

func wantRotation(t *testing.T, first, next sessionTokens) {
	t.Helper()
	if first.access == next.access || first.refreshToken == next.refreshToken {
		t.Fatal("rotation reused a token")
	}
}

func blockedRevocation(err error) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pg.ConstraintName == "no_revoke"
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

func (f *fixture) wantNoSessions(t *testing.T) {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), mocks.ReadRefreshTokenIDs)
	must(t, err)
	defer rows.Close()
	if rows.Next() {
		t.Fatal("failed login created a session")
	}
	must(t, rows.Err())
}

func (f *fixture) wantInvalidRefresh(t *testing.T, got response) {
	t.Helper()
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	f.wantQuiet(t)
}

func (f *fixture) wantRevoked(t *testing.T, token string) {
	t.Helper()
	f.wantInvalidRefresh(t, f.postWithRefreshToken(t, refresh, token))
}

func (f *fixture) wantRenewable(t *testing.T, token string, id int64) {
	t.Helper()
	f.wantSessionGrant(t, f.postWithRefreshToken(t, refresh, token), id)
}

func (f *fixture) wantHiddenFailure(t *testing.T, got response, route string, match func(error) bool) {
	t.Helper()
	wantProblem(t, got, http.StatusInternalServerError, unexpected, nil)
	if f.calls.Load() != 0 {
		t.Fatal("failed request reached protected code")
	}
	f.wantFailure(t, route, match)
	if f.errorContext.Value(requestKey{}) != route {
		t.Fatal("error callback lost request value")
	}
}

func (f *fixture) wantCancelled(t *testing.T, got response) {
	t.Helper()
	if len(got.body) != 0 || len(got.header) != 0 || f.calls.Load() != 0 {
		t.Fatal("cancelled request wrote a response or reached next")
	}
	f.wantQuiet(t)
}

func (f *fixture) wantReplayFailure(t *testing.T, w cancelOnStatus, id int64) {
	t.Helper()
	got := response{w.Code, w.Header(), w.Body.Bytes()}
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	f.wantFailure(t, "refresh", func(err error) bool { return errors.Is(err, session.ErrInvalidRefreshToken) && blockedRevocation(err) })
	if f.errorContext.Value(requestKey{}) != id {
		t.Fatal("replay callback lost request value")
	}
	if f.errorContext.Err() != nil {
		t.Fatal("replay callback inherited cancellation")
	}
}

func (f *fixture) wantLogoutLimit(t *testing.T, got response, token string, id int64, withinLimit bool) {
	t.Helper()
	if withinLimit {
		wantLogout(t, got, sessionhttp.Config{})
		f.wantRevoked(t, token)
		return
	}
	wantProblem(t, got, http.StatusBadRequest, "Too many refresh cookies", nil)
	f.wantRenewable(t, token, id)
}

func wantMountPanic(t *testing.T, got any, want string) {
	t.Helper()
	if got != want {
		t.Errorf("mount panic = %v, want %q", got, want)
	}
}

func (f *fixture) wantRefusal(t *testing.T, got response, reason string) {
	t.Helper()
	wantProblem(t, got, http.StatusUnauthorized, required, nil)
	f.wantLog(t, "DEBUG", "refused request", "reason", reason)
	if len(f.causes) != 0 || f.calls.Load() != 0 {
		t.Fatal("refusal reached callback or protected handler")
	}
}

func wantCustomAccess(t *testing.T, got response, req *http.Request, calls int) {
	t.Helper()
	if owner, ok := sessionhttp.UserID(req.Context()); ok || owner != 0 || calls != 1 || got.status != http.StatusNoContent {
		t.Fatal("custom cookie or original context mismatch")
	}
}

func (f *fixture) wantProtectedUser(t *testing.T, got response, id int64) {
	t.Helper()
	if f.calls.Load() != 1 || got.status != http.StatusOK || string(got.body) != strconv.FormatInt(id, userIDBase) {
		t.Fatal("protected handler did not receive the verified user once")
	}
}

func (f *fixture) wantCharsetAccepted(t *testing.T, path string, got response, body *failingBody, id int64) {
	t.Helper()
	if body.read {
		t.Fatal("action read a non-login body")
	}
	switch path {
	case loginPath:
		wantGrant(t, got, id)
	case refresh:
		wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	case logout, logoutAll:
		wantLogout(t, got, sessionhttp.Config{})
	}
	f.resetReports()
}

func (f *fixture) wantRememberedRotations(t *testing.T, id int64, expires time.Time, first sessionTokens, rotated, renewed response) {
	t.Helper()
	next := f.wantCookieGrant(t, rotated, id, sessionhttp.Config{}, expires)
	last := f.wantCookieGrant(t, renewed, id, sessionhttp.Config{}, expires)
	wantRotation(t, first, next)
	wantRotation(t, next, last)
}

func (f *fixture) wantBothRenewable(t *testing.T, config sessionhttp.Config, first, second userSession) {
	t.Helper()
	for _, user := range []userSession{first, second} {
		renewed := f.postWithRefreshToken(t, refresh, user.tokens.refreshToken)
		f.wantCookieGrant(t, renewed, user.id, config, time.Time{})
	}
}

func (f *fixture) wantCrossSiteDenied(t *testing.T, denied response) {
	t.Helper()
	wantProblem(t, denied, http.StatusForbidden, "Cross-origin request refused", nil)
	f.wantQuiet(t)
	if f.calls.Load() != 0 {
		t.Fatal("cross-site request reached protected code")
	}
}
