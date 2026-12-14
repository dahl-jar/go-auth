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
	f, id, input := verifiedFixture(t)
	body := strings.Replace(credentials(t, input), `,"remember":false`, "", 1)
	loginRequest := request(t, f, http.MethodPost, loginPath, body)

	signedIn := sendRequest(t, f.client, loginRequest)

	tokens := f.wantSessionGrant(t, signedIn, id)
	f.wantJar(t, protectedPath, map[string]string{accessName: tokens.access})
	f.wantJar(t, refresh, map[string]string{accessName: tokens.access, refreshName: tokens.refreshToken})
}

func TestShouldPreserveRememberedDeadline(t *testing.T) {
	f, id, first, expires := rememberedSession(t)
	f.advance(time.Minute)

	rotated := f.post(t, refresh)
	renewed := f.post(t, refresh)

	f.wantRememberedRotations(t, id, expires, first, rotated, renewed)
}

func TestShouldRotateSessionCookies(t *testing.T) {
	config := sessionhttp.Config{SameSite: http.SameSiteLaxMode, AccessCookieName: "sid", RefreshCookieName: "__Host-renew", RefreshPath: "/"}
	f := newFixture(t, config)
	id, input := f.seed(t, mocks.Verified)
	first := f.wantCookieGrant(t, login(t, f, f.client, input), id, config, time.Time{})

	rotated := f.post(t, refresh)

	next := f.wantCookieGrant(t, rotated, id, config, time.Time{})
	wantRotation(t, first, next)
	wantLogout(t, f.post(t, logout), config)
	f.wantJar(t, refresh, nil)
}

func TestShouldHideLoginFailureReason(t *testing.T) {
	f, _, verifiedUser := verifiedFixture(t)
	_, unverifiedUser := f.seed(t, mocks.Unverified)
	unknownUser := verifiedUser
	unknownUser.Identifier = rand.Text()

	unknownResponse := f.attemptLogin(t, unknownUser)
	unverifiedResponse := f.attemptLogin(t, unverifiedUser)

	wantProblem(t, unknownResponse, http.StatusUnauthorized, invalid, nil)
	wantProblem(t, unverifiedResponse, http.StatusUnauthorized, invalid, nil)
	wantSameResponse(t, unverifiedResponse, unknownResponse)
	f.wantQuiet(t)
	f.wantNoSessions(t)
}

func TestShouldClearInvalidRefreshCookies(t *testing.T) {
	for name, token := range map[string]string{"missing": "", "random": rand.Text()} {
		t.Run("should clear "+name+" refresh", func(t *testing.T) {
			f := newFixture(t, sessionhttp.Config{})

			rejected := f.postWithRefreshToken(t, refresh, token)

			f.wantInvalidRefresh(t, rejected)
		})
	}
}

func TestShouldEndOnlyTheSelectedSession(t *testing.T) {
	f, id, selected, remaining := twoSessions(t)

	loggedOut := f.postWithRefreshToken(t, logout, selected.refreshToken)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	f.wantRevoked(t, selected.refreshToken)
	f.wantRenewable(t, remaining.refreshToken, id)
}

func TestShouldClearCookiesWithoutAnActiveSession(t *testing.T) {
	f := newFixture(t, sessionhttp.Config{})

	loggedOut := f.postWithRefreshToken(t, logout, "")

	wantLogout(t, loggedOut, sessionhttp.Config{})
	f.wantQuiet(t)
}

func TestShouldEndAllUserSessions(t *testing.T) {
	f, _, first, second := twoSessions(t)
	otherID, other := f.otherSession(t)
	logoutRequest := f.withCookie(t, logoutAll, accessName, first.access)

	loggedOut := sendRequest(t, f.server.Client(), logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	f.wantRevoked(t, first.refreshToken)
	f.wantRevoked(t, second.refreshToken)
	f.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldRequireAccessForLogoutEverywhere(t *testing.T) {
	f, id, tokens := signedInFixture(t)
	logoutRequest := f.withCookie(t, logoutAll, refreshName, tokens.refreshToken)

	denied := f.serveAccessRequest(logoutRequest)

	f.wantRefusal(t, denied, missingAccess)
	f.wantRenewable(t, tokens.refreshToken, id)
}

func TestShouldHideSessionFailures(t *testing.T) {
	t.Run("should hide login read failure", func(t *testing.T) {
		f := newFixture(t, sessionhttp.Config{})
		loginRequest := f.withRoute(f.failingLogin(t), "login")

		failed := serveRequest(f.handlers.Login(), loginRequest)

		f.wantHiddenFailure(t, failed, "login", func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) })
	})
	for _, tc := range []struct{ path, route string }{
		{loginPath, "login"}, {refresh, "refresh"}, {logout, "logout"}, {protectedPath, "require_user"},
	} {
		t.Run("should hide closed pool on "+tc.route, func(t *testing.T) {
			f := newFixture(t, sessionhttp.Config{})
			req := f.withRoute(f.authenticatedRequest(t, tc.path), tc.route)
			poolClosed := f.closedPool(t)

			failed := serveRequest(f.server.Config.Handler, req)

			f.wantHiddenFailure(t, failed, tc.route, poolClosed)
		})
	}
	t.Run("should hide failed logout everywhere", func(t *testing.T) {
		f := newFixture(t, sessionhttp.Config{})
		logoutRequest := f.withRoute(f.authenticatedRequest(t, logoutAll), "logout_all")
		f.exec(t, mocks.BlockTokenRevocation)

		failed := serveRequest(f.handlers.LogoutAll(), logoutRequest)

		f.wantHiddenFailure(t, failed, "logout_all", blockedRevocation)
	})
	t.Run("should hide failure without an error callback", func(t *testing.T) {
		f := newFixture(t, sessionhttp.Config{})
		handlers := f.withoutErrorCallback(t)
		loginRequest := f.failingLogin(t)

		failed := serveRequest(handlers.Login(), loginRequest)

		wantProblem(t, failed, http.StatusInternalServerError, unexpected, nil)
		f.wantLog(t, "ERROR", "request failed", "route", "login")
	})
}

func TestShouldIgnoreCancelledFailures(t *testing.T) {
	f := newFixture(t, sessionhttp.Config{})
	for name, req := range f.cancelledRequests(t) {
		t.Run("should ignore cancelled "+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(req.Context())
			cancel()
			f.resetReports()

			cancelled := serveRequest(f.server.Config.Handler, req.WithContext(ctx))

			f.wantCancelled(t, cancelled)
		})
	}
}

func TestShouldReportFailedReplayRevocation(t *testing.T) {
	f, id, tokens := signedInFixture(t)
	replay, cancelOnWrite := f.replayRequest(t, id, tokens.refreshToken)

	f.handlers.Refresh().ServeHTTP(cancelOnWrite, replay)

	f.wantReplayFailure(t, cancelOnWrite, id)
}

func TestShouldRejectDuplicateRefreshCookies(t *testing.T) {
	f, id, victim := signedInFixture(t)
	otherID, other := f.otherSession(t)
	refreshRequest := f.withCookie(t, refresh, refreshName, other.refreshToken)
	refreshRequest.AddCookie(&http.Cookie{Name: refreshName, Value: victim.refreshToken})

	rejected := sendRequest(t, f.server.Client(), refreshRequest)

	f.wantInvalidRefresh(t, rejected)
	f.wantRenewable(t, victim.refreshToken, id)
	f.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldLogoutEveryRefreshCookie(t *testing.T) {
	f, _, victim := signedInFixture(t)
	logoutRequest := f.logoutRequest(t, rand.Text(), victim.refreshToken)

	loggedOut := sendRequest(t, f.server.Client(), logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	f.wantRevoked(t, victim.refreshToken)
}

func TestShouldLogoutRepeatedTokenOnce(t *testing.T) {
	f, _, tokens := signedInFixture(t)
	logoutRequest := f.logoutRequest(t, tokens.refreshToken, tokens.refreshToken, tokens.refreshToken)

	loggedOut := f.logoutWithTransactionLimit(logoutRequest)

	wantLogout(t, loggedOut, sessionhttp.Config{})
	f.wantRevoked(t, tokens.refreshToken)
}

func TestShouldLimitDistinctLogoutTokens(t *testing.T) {
	const limit = 8
	for _, tc := range []struct {
		name  string
		count int
	}{
		{"should accept eight different values", limit},
		{"should reject nine before revocation", limit + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, id, tokens := signedInFixture(t)
			logoutRequest := f.distinctLogoutRequest(t, tokens.refreshToken, tc.count)

			result := sendRequest(t, f.server.Client(), logoutRequest)

			f.wantLogoutLimit(t, result, tokens.refreshToken, id, tc.count == limit)
		})
	}
}
