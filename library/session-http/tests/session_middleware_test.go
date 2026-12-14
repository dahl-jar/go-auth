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
	f, id, tokens := signedInFixture(t)
	customHandler, customRequest, calls := f.customAccessRequest(t, id, tokens.access)
	defaultRequest := f.withCookie(t, protectedPath, accessName, tokens.access)
	_, alreadyAuthenticated := sessionhttp.UserID(defaultRequest.Context())

	customResponse := serveRequest(customHandler, customRequest)
	defaultResponse := sendRequest(t, f.server.Client(), defaultRequest)

	wantCustomAccess(t, customResponse, customRequest, *calls)
	if alreadyAuthenticated {
		t.Fatal("unexpected user before authentication")
	}
	f.wantProtectedUser(t, defaultResponse, id)
}

func TestShouldDenyInvalidAccess(t *testing.T) {
	for _, tc := range []struct{ name, token, reason string }{
		{"missing cookie", "", missingAccess},
		{"malformed token", "malformed", invalidAccess},
	} {
		t.Run("should deny "+tc.name, func(t *testing.T) {
			f := newFixture(t, sessionhttp.Config{})
			req := f.withCookie(t, protectedPath, accessName, tc.token)

			denied := f.serveAccessRequest(req)

			f.wantRefusal(t, denied, tc.reason)
		})
	}
	t.Run("should deny old credential version", func(t *testing.T) {
		f, id, tokens := signedInFixture(t)
		f.exec(t, mocks.BumpCredentialVersion, id)
		req := f.withCookie(t, protectedPath, accessName, tokens.access)

		denied := f.serveAccessRequest(req)

		f.wantRefusal(t, denied, invalidAccess)
	})
}

func TestShouldRejectDuplicateAccessCookies(t *testing.T) {
	config := sessionhttp.Config{AccessCookieName: "sid"}
	f := newFixture(t, config)
	first, second := f.twoUsers(t, config)

	for _, path := range []string{protectedPath, logoutAll} {
		t.Run("should refuse duplicate cookies on "+path, func(t *testing.T) {
			req := f.withCookie(t, path, config.AccessCookieName, first.tokens.access)
			req.AddCookie(&http.Cookie{Name: config.AccessCookieName, Value: second.tokens.access})

			denied := f.serveAccessRequest(req)

			f.wantRefusal(t, denied, invalidAccess)
		})
	}

	f.wantBothRenewable(t, config, first, second)
}

func TestShouldRejectCrossSiteRequests(t *testing.T) {
	f, input := browserFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll, protectedPath} {
		t.Run("should refuse cross-site POST "+path, func(t *testing.T) {
			req := f.crossSiteRequest(t, path, credentials(t, input))

			denied := serveRequest(f.server.Config.Handler, req)

			f.wantCrossSiteDenied(t, denied)
		})
	}
}

func TestShouldAllowTrustedOrigins(t *testing.T) {
	f, id, input := trustedOriginFixture(t)
	loginRequest := f.trustedRequest(t, loginPath, credentials(t, input))
	protectedRequest := f.trustedRequest(t, protectedPath, "")

	signedIn := sendRequest(t, f.client, loginRequest)
	protectedResponse := sendRequest(t, f.client, protectedRequest)

	f.wantSessionGrant(t, signedIn, id)
	f.wantProtectedUser(t, protectedResponse, id)
}
