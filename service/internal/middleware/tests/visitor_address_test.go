package middlewaretests

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/dahl-jar/go-auth/service/internal/middleware"
)

func TestShouldUseTrustedVisitorAddress(t *testing.T) {
	const (
		custom  = "Visitor"
		peer    = "192.0.2.1:443"
		visitor = "198.51.100.1"
	)
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for _, input := range []struct {
		name, remote, header string
		values               []string
		expected             string
	}{
		{"should trim spaces around IPv4", peer, custom, []string{" " + visitor + "\t"}, visitor},
		{"should unmap IPv4-mapped IPv6", peer, custom, []string{"::ffff:" + visitor}, visitor},
		{"should keep peer for duplicate headers", peer, custom, []string{visitor, visitor}, peer},
		{"port", peer, custom, []string{visitor + ":80"}, peer},
		{"list", peer, custom, []string{visitor + ", " + visitor}, peer},
		{"should keep peer for scoped IPv6", peer, custom, []string{"fe80::1%eth0"}, peer},
		{"should keep peer for malformed address", peer, custom, []string{"bad"}, peer},
		{"should keep peer without visitor header", peer, custom, nil, peer},
		{"should ignore visitor from untrusted peer", visitor, custom, []string{"192.0.2.5"}, visitor},
		{"should leave forwarded addresses to limiter", peer, "X-Forwarded-For", []string{visitor}, peer},
	} {
		t.Run(input.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", nil)
			request.RemoteAddr = input.remote
			request.Header[input.header] = input.values
			answer := httptest.NewRecorder()
			var address string
			endpoint := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				address = request.RemoteAddr
				writer.WriteHeader(http.StatusNoContent)
			})

			middleware.VisitorAddress(trusted, input.header)(endpoint).ServeHTTP(answer, request)

			if answer.Code != http.StatusNoContent || address != input.expected || request.RemoteAddr != input.remote {
				t.Errorf("status %d, visitor %q, restored %q; want 204, %q, %q", answer.Code, address, request.RemoteAddr, input.expected, input.remote)
			}
		})
	}
}
