package sessionhttptests

import (
	"net/http"
	"testing"

	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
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

	wantUserPassed(t, served, request, next, userID, parentValue)
}

func TestShouldDenyInvalidAccess(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	request := fixture.withCookie(t, protectedPath, accessName, "malformed")

	denied := serveRequest(fixture.routes, request)

	fixture.wantRefusal(t, denied, invalidAccess)
}

func TestShouldRejectDuplicateAccessCookies(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{AccessCookieName: "sid"})
	userID, input := fixture.seed(t, testsetup.VerifiedUser)
	first := fixture.sessionWithCookies(t, userID, input)
	otherID, other := fixture.otherSession(t)
	request := fixture.withCookie(t, protectedPath, "sid", first.access)
	request.AddCookie(&http.Cookie{Name: "sid", Value: other.access})
	fixture.resetReports()

	denied := serveRequest(fixture.routes, request)

	fixture.wantRefusal(t, denied, invalidAccess)
	fixture.wantRenewable(t, first.refreshToken, userID)
	fixture.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldRejectCrossSiteRequests(t *testing.T) {
	fixture, input := browserFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll, protectedPath} {
		t.Run("should refuse cross-site POST "+path, func(t *testing.T) {
			request := fixture.crossSiteRequest(t, path, credentials(t, input))

			denied := serveRequest(fixture.routes, request)

			wantProblem(t, denied, http.StatusForbidden, "Cross-origin request refused", nil)
			fixture.wantQuiet(t)
			if fixture.calls.Load() != 0 {
				t.Fatal("cross-site request reached protected code")
			}
		})
	}
}

func TestShouldAllowTrustedOrigins(t *testing.T) {
	origins := []string{trusted}
	fixture := newFixture(t, sessionhttp.Config{TrustedOrigins: origins})
	origins[0] = ""
	userID, input := fixture.seed(t, testsetup.VerifiedUser)
	loginRequest := fixture.trustedRequest(t, loginPath, credentials(t, input))
	protectedRequest := fixture.trustedRequest(t, protectedPath, "")

	signedIn := sendRequest(t, fixture.client, loginRequest)
	protectedResponse := sendRequest(t, fixture.client, protectedRequest)

	fixture.wantSessionGrant(t, signedIn, userID)
	fixture.wantProtectedUser(t, protectedResponse, userID)
}
