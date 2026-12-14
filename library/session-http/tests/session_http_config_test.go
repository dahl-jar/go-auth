package sessionhttptests

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(*sessionhttp.Config)
		want   string
	}{
		{"should reject missing sessions", func(c *sessionhttp.Config) { c.Sessions = nil }, "sessionhttp: Sessions is required"},
		{"should reject empty path", func(c *sessionhttp.Config) { c.RefreshPath = "" }, "sessionhttp: RefreshPath must start with /"},
		{"should reject relative path", func(c *sessionhttp.Config) { c.RefreshPath = "relative" }, "sessionhttp: RefreshPath must start with /"},
		{"should reject default mode", func(c *sessionhttp.Config) { c.SameSite = http.SameSiteDefaultMode }, "sessionhttp: SameSite must be Strict or Lax"},
		{"should reject none mode", func(c *sessionhttp.Config) { c.SameSite = http.SameSiteNoneMode }, "sessionhttp: SameSite must be Strict or Lax"},
		{"should reject negative limit", func(c *sessionhttp.Config) { c.MaxBodyBytes = -1 }, "sessionhttp: MaxBodyBytes must be non-negative"},
		{"should reject invalid access name", func(c *sessionhttp.Config) { c.AccessCookieName = "bad name" }, "sessionhttp: AccessCookieName must be a valid cookie name"},
		{"should reject invalid refresh name", func(c *sessionhttp.Config) { c.RefreshCookieName = "bad name" }, "sessionhttp: RefreshCookieName must be a valid cookie name"},
		{"should reject default access collision", func(c *sessionhttp.Config) { c.RefreshCookieName = "__Host-access" }, "sessionhttp: AccessCookieName and RefreshCookieName must differ"},
		{"should reject default refresh collision", func(c *sessionhttp.Config) { c.AccessCookieName = "__Secure-refresh" }, "sessionhttp: AccessCookieName and RefreshCookieName must differ"},
		{"should reject exact host prefix", func(c *sessionhttp.Config) { c.RefreshCookieName = "__Host-" }, "sessionhttp: RefreshCookieName with prefix __Host- requires RefreshPath /"},
		{"should reject mixed case host prefix", func(c *sessionhttp.Config) { c.RefreshCookieName = "__hOsT-refresh" }, "sessionhttp: RefreshCookieName with prefix __Host- requires RefreshPath /"},
		{"should reject semicolon", func(c *sessionhttp.Config) { c.RefreshPath = "/sessions;path" }, "sessionhttp: RefreshPath contains an invalid cookie path byte"},
		{"should reject invalid second origin", func(c *sessionhttp.Config) { c.TrustedOrigins = []string{trusted, trusted + "/path"} }, "sessionhttp: TrustedOrigins contains an invalid origin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := sessionhttp.Config{Sessions: new(session.Service), RefreshPath: refreshPath}
			tc.change(&config)
			handlers, err := sessionhttp.NewHandlers(config)
			if handlers != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewHandlers returned handlers=%t, error=%v, want nil handlers and %q", handlers != nil, err, tc.want)
			}
		})
	}
}

func TestShouldUseSessionDefaults(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	h, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: new(session.Service), RefreshPath: refreshPath})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.RequireUser(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || !strings.Contains(logs.String(), "missing access cookie") {
		t.Errorf("missing cookie: status %d, default log %q, want 401 and refusal reason", w.Code, logs.String())
	}
}

func TestShouldPanicForUninitializedHandlers(t *testing.T) {
	t.Parallel()
	const want = "sessionhttp: uninitialized handlers"
	var unbuilt *sessionhttp.Handlers
	zero := new(sessionhttp.Handlers)
	for name, mount := range map[string]func() http.Handler{
		"login on nil":                       unbuilt.Login,
		"login on zero":                      zero.Login,
		"refresh on zero":                    zero.Refresh,
		"logout on zero":                     zero.Logout,
		"logout everywhere on zero":          zero.LogoutAll,
		"require user with nil next on zero": func() http.Handler { return zero.RequireUser(nil) },
	} {
		t.Run("should panic when mounting "+name+" handlers", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if got := recover(); got != want {
					t.Errorf("mount panic = %v, want %q", got, want)
				}
			}()
			mount()
		})
	}
}

func TestShouldPanicForNilNextHandler(t *testing.T) {
	const want = "sessionhttp: nil next handler"
	h, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: new(session.Service), RefreshPath: refreshPath})
	must(t, err)
	defer func() {
		if got := recover(); got != want {
			t.Errorf("mount panic = %v, want %q", got, want)
		}
	}()
	h.RequireUser(nil)
}
