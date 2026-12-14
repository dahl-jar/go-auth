package sessionhttptests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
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

func send(t *testing.T, client *http.Client, req *http.Request) response {
	t.Helper()
	res, err := client.Do(req)
	must(t, err)
	body, readErr := io.ReadAll(res.Body)
	closeErr := res.Body.Close()
	must(t, readErr)
	must(t, closeErr)
	return response{res.StatusCode, res.Header.Clone(), body}
}

func record(handler http.Handler, req *http.Request) response {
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
	return send(t, client, request(t, f, http.MethodPost, loginPath, credentials(t, input)))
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

func (f *fixture) action(t *testing.T, path, token string) response {
	t.Helper()
	return send(t, f.server.Client(), f.withCookie(t, path, refreshName, token))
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

type pair struct{ access, renew string }

func (f *fixture) wantCookieGrant(t *testing.T, got response, id int64, config sessionhttp.Config, expires time.Time) pair {
	t.Helper()
	wantGrant(t, got, id)
	access, renew := wantCookies(t, got, config, expires)
	owner, err := f.sessions.CheckAccessToken(t.Context(), access)
	must(t, err)
	if owner != id {
		t.Fatal("wrong access token owner")
	}
	return pair{access, renew}
}

func (f *fixture) wantSessionGrant(t *testing.T, got response, id int64) pair {
	t.Helper()
	return f.wantCookieGrant(t, got, id, sessionhttp.Config{}, time.Time{})
}

func (f *fixture) start(t *testing.T, id int64, input session.LoginInput) pair {
	t.Helper()
	return f.wantSessionGrant(t, login(t, f, f.newClient(t), input), id)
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

func wantPrivateTokens(t *testing.T, got response, access, renew string) {
	t.Helper()
	var headers bytes.Buffer
	must(t, got.header.Write(&headers))
	for _, token := range []string{access, renew} {
		if bytes.Count(headers.Bytes(), []byte(token)) != 1 || bytes.Contains(got.body, []byte(token)) {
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
