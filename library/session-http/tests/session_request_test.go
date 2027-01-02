package sessionhttptests

import (
	"net/http"
	"strings"
	"testing"

	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

const (
	defaultLimit = 4096
	customLimit  = 512
)

func TestShouldRequirePost(t *testing.T) {
	fixture, _ := browserFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll} {
		t.Run("should refuse GET "+path, func(t *testing.T) {
			request := newRequest(t, fixture, http.MethodGet, path, "")

			got := sendRequest(t, fixture.client, request)

			wantProblem(t, got, http.StatusMethodNotAllowed, "Method not allowed", nil)
			wantHeader(t, got, "Allow", http.MethodPost)
			fixture.wantQuiet(t)
		})
	}
}

func TestShouldAcceptSpaceOnlyPassword(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	seeded := testsetup.SeedHashedUser(t, fixture.pool, fixture.passwords, strings.Repeat(" ", 20), testsetup.VerifiedUser)

	signedIn := fixture.post(t, loginPath, credentials(t, seeded.Input))

	fixture.wantSessionGrant(t, signedIn, seeded.ID)
}

func TestShouldRejectMalformedLogin(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	for name, body := range map[string]string{
		"blank identifier": `{"identifier":" \t","password":"p"}`,
		"empty password":   `{"identifier":"u","password":""}`,
	} {
		t.Run("should reject "+name, func(t *testing.T) {
			request := newRequest(t, fixture, http.MethodPost, loginPath, body)

			got := serveRequest(fixture.handlers.Login(), request)

			wantProblem(t, got, http.StatusBadRequest, "Malformed request body", nil)
			fixture.wantQuiet(t)
		})
	}
}

func TestShouldLimitLoginBytes(t *testing.T) {
	t.Run("should enforce the default 4096 byte limit", func(t *testing.T) {
		fixture, userID, input := verifiedFixture(t)
		valid := credentials(t, input)
		padded := valid + strings.Repeat(" ", defaultLimit-len(valid))

		accepted := serveRequest(fixture.handlers.Login(), newRequest(t, fixture, http.MethodPost, loginPath, padded))
		oversized := serveRequest(fixture.handlers.Login(), newRequest(t, fixture, http.MethodPost, loginPath, padded+" "))

		fixture.wantSessionGrant(t, accepted, userID)
		wantProblem(t, oversized, http.StatusRequestEntityTooLarge, "Request body too large", nil)
		fixture.wantQuiet(t)
	})
	t.Run("should enforce configured MaxBodyBytes", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{MaxBodyBytes: customLimit})
		body := `{"identifier":"u","password":"p"}`
		oversized := newRequest(t, fixture, http.MethodPost, loginPath, body+strings.Repeat(" ", customLimit+1-len(body)))

		got := serveRequest(fixture.handlers.Login(), oversized)

		wantProblem(t, got, http.StatusRequestEntityTooLarge, "Request body too large", nil)
		fixture.wantQuiet(t)
	})
}
