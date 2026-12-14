package sessionhttptests

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

func TestShouldIssueSessionCookies(t *testing.T) {
	fixture, userID, input := verifiedFixture(t)
	body := strings.Replace(credentials(t, input), `,"remember":false`, "", 1)
	loginRequest := newRequest(t, fixture, http.MethodPost, loginPath, body)

	signedIn := sendRequest(t, fixture.client, loginRequest)

	tokens := fixture.wantSessionGrant(t, signedIn, userID)
	fixture.wantJar(t, protectedPath, map[string]string{accessName: tokens.access})
	fixture.wantJar(t, refresh, map[string]string{accessName: tokens.access, refreshName: tokens.refreshToken})
}

func TestShouldPreserveRememberedDeadline(t *testing.T) {
	fixture, userID, first, expires := rememberedSession(t)
	fixture.advance(time.Minute)

	rotated := fixture.post(t, refresh)
	renewed := fixture.post(t, refresh)

	fixture.wantRememberedRotations(t, userID, expires, first, rotated, renewed)
}

func customCookies() sessionhttp.Config {
	return sessionhttp.Config{SameSite: http.SameSiteLaxMode, AccessCookieName: "sid", RefreshCookieName: "__Host-renew", RefreshPath: "/"}
}

func TestShouldRotateSessionCookies(t *testing.T) {
	config := customCookies()
	fixture := newFixture(t, config)
	userID, input := fixture.seed(t, mocks.Verified)
	signedIn := login(t, fixture, fixture.client, input)

	rotated := fixture.post(t, refresh)

	first := fixture.wantCookieGrant(t, signedIn, userID, config, time.Time{})
	next := fixture.wantCookieGrant(t, rotated, userID, config, time.Time{})
	wantRotation(t, first, next)
}

func TestShouldClearCustomCookiesOnLogout(t *testing.T) {
	config := customCookies()
	fixture := newFixture(t, config)
	_, input := fixture.seed(t, mocks.Verified)
	login(t, fixture, fixture.client, input)

	loggedOut := fixture.post(t, logout)

	wantLogout(t, loggedOut, config)
	fixture.wantJar(t, refresh, nil)
}

func TestShouldHideLoginFailureReason(t *testing.T) {
	fixture, _, verifiedUser := verifiedFixture(t)
	_, unverifiedUser := fixture.seed(t, mocks.Unverified)
	unknownUser := verifiedUser
	unknownUser.Identifier = rand.Text()

	unknownResponse := fixture.attemptLogin(t, unknownUser)
	unverifiedResponse := fixture.attemptLogin(t, unverifiedUser)

	wantProblem(t, unknownResponse, http.StatusUnauthorized, invalid, nil)
	wantProblem(t, unverifiedResponse, http.StatusUnauthorized, invalid, nil)
	wantSameResponse(t, unverifiedResponse, unknownResponse)
	fixture.wantQuiet(t)
	fixture.wantNoSessions(t)
}

func TestShouldClearInvalidRefreshCookies(t *testing.T) {
	for name, token := range map[string]string{"missing": "", "random": rand.Text()} {
		t.Run("should clear "+name+" refresh", func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{})

			rejected := fixture.postWithRefreshToken(t, refresh, token)

			fixture.wantInvalidRefresh(t, rejected)
		})
	}
}

func TestShouldEndOnlyTheSelectedSession(t *testing.T) {
	fixture, userID, selected, remaining := twoSessions(t)

	loggedOut := fixture.postWithRefreshToken(t, logout, selected.refreshToken)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	fixture.wantRevoked(t, selected.refreshToken)
	fixture.wantRenewable(t, remaining.refreshToken, userID)
}

func TestShouldClearCookiesWithoutAnActiveSession(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})

	loggedOut := fixture.postWithRefreshToken(t, logout, "")

	wantLogout(t, loggedOut, sessionhttp.Config{})
	fixture.wantQuiet(t)
}

func TestShouldEndAllUserSessions(t *testing.T) {
	fixture, _, first, second := twoSessions(t)
	otherID, other := fixture.otherSession(t)
	logoutRequest := fixture.withCookie(t, logoutAll, accessName, first.access)

	loggedOut := sendRequest(t, fixture.server.Client(), logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	fixture.wantRevoked(t, first.refreshToken)
	fixture.wantRevoked(t, second.refreshToken)
	fixture.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldRequireAccessForLogoutEverywhere(t *testing.T) {
	fixture, userID, tokens := signedInFixture(t)
	logoutRequest := fixture.withCookie(t, logoutAll, refreshName, tokens.refreshToken)

	denied := serveRequest(fixture.routes, logoutRequest)

	fixture.wantRefusal(t, denied, missingAccess)
	fixture.wantRenewable(t, tokens.refreshToken, userID)
}

func TestShouldHideSessionFailures(t *testing.T) {
	t.Run("should hide login read failure", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		loginRequest := fixture.withRoute(fixture.failingLogin(t), "login")

		failed := serveRequest(fixture.handlers.Login(), loginRequest)

		fixture.wantHiddenFailure(t, failed, "login", func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) })
	})
	for _, tc := range []struct{ path, route string }{
		{loginPath, "login"}, {refresh, "refresh"}, {logout, "logout"}, {protectedPath, "require_user"},
	} {
		t.Run("should hide closed pool on "+tc.route, func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{})
			request := fixture.withRoute(fixture.authenticatedRequest(t, tc.path), tc.route)
			poolClosed := fixture.closedPool(t)

			failed := serveRequest(fixture.routes, request)

			fixture.wantHiddenFailure(t, failed, tc.route, poolClosed)
		})
	}
	t.Run("should hide failed logout everywhere", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		logoutRequest := fixture.withRoute(fixture.authenticatedRequest(t, logoutAll), "logout_all")
		fixture.exec(t, mocks.BlockTokenRevocation)

		failed := serveRequest(fixture.handlers.LogoutAll(), logoutRequest)

		fixture.wantHiddenFailure(t, failed, "logout_all", blockedRevocation)
	})
	t.Run("should hide failure without an error callback", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		handlers := fixture.withoutErrorCallback(t)
		loginRequest := fixture.failingLogin(t)

		failed := serveRequest(handlers.Login(), loginRequest)

		wantProblem(t, failed, http.StatusInternalServerError, unexpected, nil)
		fixture.wantLog(t, "ERROR", "request failed", "route", "login")
	})
}

func TestShouldIgnoreCancelledFailures(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	for name, request := range fixture.closedPoolRequests(t) {
		t.Run("should ignore cancelled "+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(request.Context())
			cancel()
			fixture.resetReports()

			cancelled := serveRequest(fixture.routes, request.WithContext(ctx))

			fixture.wantCancelled(t, cancelled)
		})
	}
}

func TestShouldReportFailedReplayRevocation(t *testing.T) {
	fixture, userID, tokens := signedInFixture(t)
	replay, cancelOnWrite := fixture.replayRequest(t, userID, tokens.refreshToken)

	fixture.handlers.Refresh().ServeHTTP(cancelOnWrite, replay)

	fixture.wantReplayFailure(t, cancelOnWrite, userID)
}

func TestShouldRejectDuplicateRefreshCookies(t *testing.T) {
	fixture, userID, victim := signedInFixture(t)
	otherID, other := fixture.otherSession(t)
	refreshRequest := fixture.withCookie(t, refresh, refreshName, other.refreshToken)
	refreshRequest.AddCookie(&http.Cookie{Name: refreshName, Value: victim.refreshToken})

	rejected := sendRequest(t, fixture.server.Client(), refreshRequest)

	fixture.wantInvalidRefresh(t, rejected)
	fixture.wantRenewable(t, victim.refreshToken, userID)
	fixture.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldLogoutEveryRefreshCookie(t *testing.T) {
	fixture, _, victim := signedInFixture(t)
	logoutRequest := fixture.logoutRequest(t, rand.Text(), victim.refreshToken)

	loggedOut := sendRequest(t, fixture.server.Client(), logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	fixture.wantRevoked(t, victim.refreshToken)
}

func TestShouldLogoutRepeatedTokenOnce(t *testing.T) {
	fixture, _, tokens := signedInFixture(t)
	logoutRequest := fixture.logoutRequest(t, tokens.refreshToken, tokens.refreshToken, tokens.refreshToken)
	transactions := fixture.store.transactions.Load()

	loggedOut := serveRequest(fixture.handlers.Logout(), logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	fixture.wantTransactions(t, transactions+1)
	fixture.wantRevoked(t, tokens.refreshToken)
}

func TestShouldLimitDistinctLogoutTokens(t *testing.T) {
	const limit = 8
	t.Run("should accept eight different values", func(t *testing.T) {
		fixture, _, tokens := signedInFixture(t)
		logoutRequest := fixture.distinctLogoutRequest(t, tokens.refreshToken, limit)

		loggedOut := sendRequest(t, fixture.server.Client(), logoutRequest)

		wantLogout(t, loggedOut, sessionhttp.Config{})
		fixture.wantRevoked(t, tokens.refreshToken)
	})
	t.Run("should reject nine before revocation", func(t *testing.T) {
		fixture, userID, tokens := signedInFixture(t)
		logoutRequest := fixture.distinctLogoutRequest(t, tokens.refreshToken, limit+1)

		rejected := sendRequest(t, fixture.server.Client(), logoutRequest)

		wantProblem(t, rejected, http.StatusBadRequest, "Too many refresh cookies", nil)
		fixture.wantRenewable(t, tokens.refreshToken, userID)
	})
}
