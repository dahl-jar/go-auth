package sessionhttptests

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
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
		{"should reject missing sessions", func(config *sessionhttp.Config) { config.Sessions = nil }, "sessionhttp: Sessions is required"},
		{"should reject relative path", func(config *sessionhttp.Config) { config.RefreshPath = "relative" }, "sessionhttp: RefreshPath must start with /"},
		{"should reject default mode", func(config *sessionhttp.Config) { config.SameSite = http.SameSiteDefaultMode }, "sessionhttp: SameSite must be Strict or Lax"},
		{"should reject none mode", func(config *sessionhttp.Config) { config.SameSite = http.SameSiteNoneMode }, "sessionhttp: SameSite must be Strict or Lax"},
		{"should reject negative limit", func(config *sessionhttp.Config) { config.MaxBodyBytes = -1 }, "sessionhttp: MaxBodyBytes must be non-negative"},
		{"should reject invalid access name", func(config *sessionhttp.Config) { config.AccessCookieName = "bad name" }, "sessionhttp: AccessCookieName must be a valid cookie name"},
		{"should reject invalid refresh name", func(config *sessionhttp.Config) { config.RefreshCookieName = "bad name" }, "sessionhttp: RefreshCookieName must be a valid cookie name"},
		{"should reject default access collision", func(config *sessionhttp.Config) { config.RefreshCookieName = "__Host-access" }, "sessionhttp: AccessCookieName and RefreshCookieName must differ"},
		{"should reject exact host prefix", func(config *sessionhttp.Config) { config.RefreshCookieName = "__Host-" }, "sessionhttp: RefreshCookieName with prefix __Host- requires RefreshPath /"},
		{"should reject mixed case host prefix", func(config *sessionhttp.Config) { config.RefreshCookieName = "__hOsT-refresh" }, "sessionhttp: RefreshCookieName with prefix __Host- requires RefreshPath /"},
		{"should reject semicolon", func(config *sessionhttp.Config) { config.RefreshPath = "/sessions;path" }, "sessionhttp: RefreshPath contains an invalid cookie path byte"},
		{"should reject invalid second origin", func(config *sessionhttp.Config) { config.TrustedOrigins = []string{trusted, trusted + "/path"} }, "sessionhttp: TrustedOrigins contains an invalid origin"},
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
	testlogs.SetDefaultLogger(t, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	handlers := defaultHandlers(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)

	denied := serveRequest(handlers.RequireUser(http.NotFoundHandler()), request)

	if denied.status != http.StatusUnauthorized || !strings.Contains(logs.String(), "missing access cookie") {
		t.Errorf("missing cookie: status %d, default log %q, want 401 and refusal reason", denied.status, logs.String())
	}
}

func TestShouldPanicForUninitializedHandlers(t *testing.T) {
	t.Parallel()
	const want = "sessionhttp: uninitialized handlers"
	var unbuilt *sessionhttp.Handlers
	zero := new(sessionhttp.Handlers)
	for name, mount := range map[string]func() http.Handler{
		"login on nil":                       unbuilt.Login,
		"refresh on zero":                    zero.Refresh,
		"logout on zero":                     zero.Logout,
		"logout everywhere on zero":          zero.LogoutAll,
		"require user with nil next on zero": func() http.Handler { return zero.RequireUser(nil) },
	} {
		t.Run("should panic when mounting "+name+" handlers", func(t *testing.T) {
			t.Parallel()

			panicValue := mountPanic(mount)

			wantMountPanic(t, panicValue, want)
		})
	}
}

func TestShouldPanicForNilNextHandler(t *testing.T) {
	const want = "sessionhttp: nil next handler"
	handlers := defaultHandlers(t)

	panicValue := mountPanic(func() http.Handler { return handlers.RequireUser(nil) })

	wantMountPanic(t, panicValue, want)
}

func defaultHandlers(t *testing.T) *sessionhttp.Handlers {
	t.Helper()
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: new(session.Service), RefreshPath: refreshPath})
	must(t, err)
	return handlers
}

func mountPanic(mount func() http.Handler) (value any) {
	defer func() { value = recover() }()
	mount()
	return nil
}
