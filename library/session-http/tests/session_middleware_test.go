package sessionhttptests

import (
	"net/http"
	"testing"

	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

const (
	missingAccess = "missing access cookie"
	invalidAccess = "invalid access token"
	fetchSite     = "Sec-Fetch-Site"
)

func TestShouldPassVerifiedUserID(t *testing.T) {
	t.Run("should pass the user ID to the protected handler", func(t *testing.T) {
		fixture, userID, tokens := signedInFixture(t)
		request := fixture.withCookie(t, protectedPath, accessName, tokens.access)

		served := sendRequest(t, fixture.server.Client(), request)

		fixture.wantProtectedUser(t, served, userID)
	})
	t.Run("should keep the parent context with a custom cookie name", func(t *testing.T) {
		const customName = "sid"
		fixture, userID, tokens := signedInFixture(t)
		handlers := fixture.buildHandlers(t, sessionhttp.Config{AccessCookieName: customName})
		next := new(recordingHandler)
		parentValue := userID + 1
		request := fixture.withCookie(t, protectedPath, customName, tokens.access)
		request = request.WithContext(parentContext{request.Context(), parentValue})

		served := serveRequest(handlers.RequireUser(next), request)

		wantUserPassed(t, served, next, userID, parentValue)
		wantNoUser(t, request)
	})
}

func TestShouldDenyInvalidAccess(t *testing.T) {
	for _, tc := range []struct{ name, token, reason string }{
		{"missing cookie", "", missingAccess},
		{"malformed token", "malformed", invalidAccess},
	} {
		t.Run("should deny "+tc.name, func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{})
			request := fixture.withCookie(t, protectedPath, accessName, tc.token)

			denied := serveRequest(fixture.routes, request)

			fixture.wantRefusal(t, denied, tc.reason)
		})
	}
	t.Run("should deny old credential version", func(t *testing.T) {
		fixture, userID, tokens := signedInFixture(t)
		fixture.exec(t, mocks.BumpCredentialVersion, userID)
		request := fixture.withCookie(t, protectedPath, accessName, tokens.access)

		denied := serveRequest(fixture.routes, request)

		fixture.wantRefusal(t, denied, invalidAccess)
	})
}

func TestShouldRejectDuplicateAccessCookies(t *testing.T) {
	config := sessionhttp.Config{AccessCookieName: "sid"}
	fixture := newFixture(t, config)
	first, second := fixture.twoUsers(t, config)

	for _, path := range []string{protectedPath, logoutAll} {
		t.Run("should refuse duplicate cookies on "+path, func(t *testing.T) {
			request := fixture.withCookie(t, path, config.AccessCookieName, first.tokens.access)
			request.AddCookie(&http.Cookie{Name: config.AccessCookieName, Value: second.tokens.access})
			fixture.resetReports()

			denied := serveRequest(fixture.routes, request)

			fixture.wantRefusal(t, denied, invalidAccess)
		})
	}

	fixture.wantBothRenewable(t, config, first, second)
}

func TestShouldRejectCrossSiteRequests(t *testing.T) {
	fixture, input := browserFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll, protectedPath} {
		t.Run("should refuse cross-site POST "+path, func(t *testing.T) {
			request := fixture.crossSiteRequest(t, path, credentials(t, input))

			denied := serveRequest(fixture.routes, request)

			fixture.wantCrossSiteDenied(t, denied)
		})
	}
}

func TestShouldAllowTrustedOrigins(t *testing.T) {
	fixture, userID, input := trustedOriginFixture(t)
	loginRequest := fixture.trustedRequest(t, loginPath, credentials(t, input))
	protectedRequest := fixture.trustedRequest(t, protectedPath, "")

	signedIn := sendRequest(t, fixture.client, loginRequest)
	protectedResponse := sendRequest(t, fixture.client, protectedRequest)

	fixture.wantSessionGrant(t, signedIn, userID)
	fixture.wantProtectedUser(t, protectedResponse, userID)
}
