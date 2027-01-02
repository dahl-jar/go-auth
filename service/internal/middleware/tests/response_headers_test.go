package middlewaretests

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/dahl-jar/go-auth/service/internal/middleware"
)

const (
	frontend       = "https://app.example"
	foreign        = frontend + ".invalid"
	requestMethod  = "Access-Control-Request-Method"
	requestHeaders = "Access-Control-Request-Headers"
)

func TestShouldAllowFrontendPreflight(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run("should allow "+method, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/login", nil)
			request.Header.Set("Origin", frontend)
			request.Header.Set(requestMethod, method)
			request.Header.Set(requestHeaders, "authorization, content-type")

			answer := browserAnswer(request)

			wantPreflight(t, answer)
		})
	}
}

func wantPreflight(t *testing.T, answer *httptest.ResponseRecorder) {
	t.Helper()
	if answer.Code != http.StatusNoContent || !slices.Equal(answer.Header().Values("Vary"), []string{"Origin", requestMethod, requestHeaders}) {
		t.Fatalf("preflight: %d %v", answer.Code, answer.Header())
	}
	wantHeaders(t, answer.Header(), map[string]string{
		"Access-Control-Allow-Origin":      frontend,
		"Access-Control-Allow-Credentials": "true",
		"Access-Control-Allow-Methods":     "GET, POST, PUT, DELETE, OPTIONS",
		"Access-Control-Allow-Headers":     "Authorization, Content-Type, X-Request-Id",
		"Access-Control-Max-Age":           "3600",
	})
}

func TestShouldDenyInvalidPreflight(t *testing.T) {
	for _, input := range []struct {
		name, origin, method string
		headers              []string
	}{
		{"foreign origin", foreign, http.MethodPost, nil},
		{"unsupported method", frontend, http.MethodPatch, nil},
		{"extra header", frontend, http.MethodPost, []string{"Authorization", "Content-Type, Extra"}},
		{"empty element", frontend, http.MethodPost, []string{"Authorization,"}},
	} {
		t.Run("should deny "+input.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/login", nil)
			request.Header.Set("Origin", input.origin)
			request.Header.Set(requestMethod, input.method)
			request.Header[requestHeaders] = input.headers

			answer := browserAnswer(request)

			if answer.Code != http.StatusForbidden || answer.Body.Len() != 0 {
				t.Fatalf("denial: %d %s", answer.Code, answer.Body)
			}
			wantNoGrants(t, answer.Header())
		})
	}
}

func TestShouldLimitErrorAccessToFrontend(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", nil)
	request.Header.Set("Origin", frontend)
	lookalike := request.Clone(t.Context())
	lookalike.Header.Set("Origin", foreign)

	allowed := browserAnswer(request)
	denied := browserAnswer(lookalike)

	if allowed.Code != http.StatusTooManyRequests || denied.Code != allowed.Code {
		t.Fatalf("rate limits: %d, %d", allowed.Code, denied.Code)
	}
	wantSecurityHeaders(t, allowed.Header())
	wantHeaders(t, allowed.Header(), map[string]string{"Access-Control-Allow-Origin": frontend, "Access-Control-Allow-Credentials": "true", "Access-Control-Expose-Headers": "X-Request-Id, Retry-After", "Vary": "Origin"})
	wantNoGrants(t, denied.Header())
}

func browserAnswer(request *http.Request) *httptest.ResponseRecorder {
	answer := httptest.NewRecorder()
	handler := middleware.CrossOrigin([]string{frontend})(http.HandlerFunc(rateLimited))
	middleware.SecurityHeaders(handler).ServeHTTP(answer, request)
	return answer
}

func rateLimited(writer http.ResponseWriter, _ *http.Request) {
	writer.WriteHeader(http.StatusTooManyRequests)
}

func wantNoGrants(t *testing.T, header http.Header) {
	t.Helper()
	for name := range header {
		if strings.HasPrefix(name, "Access-Control-") {
			t.Errorf("unexpected grant %s", name)
		}
	}
}

func wantSecurityHeaders(t *testing.T, header http.Header) {
	t.Helper()
	wantHeaders(t, header, map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "max-age=31536000 ; includeSubDomains",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "camera=(), microphone=(), geolocation=()",
		"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
		"X-XSS-Protection":          "0",
	})
}

func wantHeaders(t *testing.T, header http.Header, expected map[string]string) {
	t.Helper()
	for name, value := range expected {
		if header.Get(name) != value {
			t.Errorf("%s = %q, want %q", name, header.Get(name), value)
		}
	}
}
