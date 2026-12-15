package sessionhttptests

import (
	"net/http"
	"testing"

	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

const (
	invalidAccess = "invalid access token"
	fetchSite     = "Sec-Fetch-Site"
)

func TestShouldPassVerifiedUserID(t *testing.T) {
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
}

func TestShouldDenyInvalidAccess(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	request := fixture.withCookie(t, protectedPath, accessName, "malformed")

	denied := serveRequest(fixture.routes, request)

	fixture.wantRefusal(t, denied, invalidAccess)
}

func TestShouldRejectDuplicateAccessCookies(t *testing.T) {
	config := sessionhttp.Config{AccessCookieName: "sid"}
	fixture := newFixture(t, config)
	first, second := fixture.twoUsers(t, config)
	request := fixture.withCookie(t, protectedPath, config.AccessCookieName, first.tokens.access)
	request.AddCookie(&http.Cookie{Name: config.AccessCookieName, Value: second.tokens.access})
	fixture.resetReports()

	denied := serveRequest(fixture.routes, request)

	fixture.wantRefusal(t, denied, invalidAccess)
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
