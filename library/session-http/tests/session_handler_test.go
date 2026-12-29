package sessionhttptests

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

func TestShouldIssueSessionCookies(t *testing.T) {
	fixture, userID, input := verifiedFixture(t)
	body := strings.Replace(credentials(t, input), `,"remember":false`, "", 1)
	loginRequest := newRequest(t, fixture, http.MethodPost, loginPath, body)

	signedIn := sendRequest(t, fixture.client, loginRequest)

	tokens := fixture.wantCookieGrant(t, signedIn, userID, sessionhttp.Config{}, time.Time{})
	fixture.wantJar(t, protectedPath, map[string]string{accessName: tokens.access})
	fixture.wantJar(t, refresh, map[string]string{accessName: tokens.access, refreshName: tokens.refreshToken})
}

func TestShouldRenewRememberedCookies(t *testing.T) {
	fixture, userID, first, expires := rememberedSession(t)
	fixture.clock.Advance(time.Minute)

	rotated := fixture.post(t, refresh)
	renewed := fixture.post(t, refresh)

	fixture.wantRememberedRotations(t, userID, expires.Add(time.Minute), first, rotated, renewed)
}

func customCookies() sessionhttp.Config {
	return sessionhttp.Config{SameSite: http.SameSiteLaxMode, AccessCookieName: "sid", RefreshCookieName: "__Host-renew", RefreshPath: "/"}
}

func TestShouldRotateSessionCookies(t *testing.T) {
	config := customCookies()
	fixture := newFixture(t, config)
	userID, input := fixture.seed(t, testsetup.VerifiedUser)
	signedIn := login(t, fixture, fixture.client, input)

	rotated := fixture.post(t, refresh)

	first := fixture.wantCookieGrant(t, signedIn, userID, config, time.Time{})
	next := fixture.wantCookieGrant(t, rotated, userID, config, time.Time{})
	wantRotation(t, first, next)
}

func TestShouldHideAccountStatusForWrongPasswords(t *testing.T) {
	fixture, _, verifiedUser := verifiedFixture(t)
	_, unverifiedUser := fixture.seed(t, testsetup.UnverifiedUser)
	verifiedUser.Password = rand.Text()
	unverifiedUser.Password = verifiedUser.Password
	unknownUser := verifiedUser
	unknownUser.Identifier = rand.Text()

	unknownResponse := fixture.attemptLogin(t, unknownUser)
	verifiedResponse := fixture.attemptLogin(t, verifiedUser)
	unverifiedResponse := fixture.attemptLogin(t, unverifiedUser)

	wantProblem(t, unknownResponse, http.StatusUnauthorized, invalid, nil)
	wantSameResponse(t, verifiedResponse, unknownResponse)
	wantSameResponse(t, unverifiedResponse, unknownResponse)
	fixture.wantQuiet(t)
	fixture.wantNoSessions(t)
}

func TestShouldRequestEmailVerificationAtLogin(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	_, input := fixture.seed(t, testsetup.UnverifiedUser)

	response := fixture.attemptLogin(t, input)

	wantProblem(t, response, http.StatusForbidden, "Verify your email to log in", nil)
	fixture.wantQuiet(t)
	fixture.wantNoSessions(t)
}

func TestShouldClearInvalidRefreshCookies(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})

	rejected := fixture.postWithRefreshToken(t, "")

	fixture.wantInvalidRefresh(t, rejected)
}

func TestShouldClearCookiesWithoutAnActiveSession(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})

	loggedOut := fixture.post(t, logout)

	wantLogout(t, loggedOut)
	fixture.wantQuiet(t)
}

func TestShouldEndAllUserSessions(t *testing.T) {
	fixture, first, second := twoSessions(t)
	otherID, other := fixture.otherSession(t)
	logoutRequest := fixture.withCookie(t, logoutAll, accessName, first.access)

	loggedOut := sendRequest(t, fixture.server.Client(), logoutRequest)

	wantLogout(t, loggedOut)
	fixture.wantRevoked(t, first.refreshToken)
	fixture.wantRevoked(t, second.refreshToken)
	fixture.wantRenewable(t, other.refreshToken, otherID)
}

func TestShouldRequireAccessForLogoutEverywhere(t *testing.T) {
	fixture, userID, tokens := signedInFixture(t)
	logoutRequest := fixture.withCookie(t, logoutAll, refreshName, tokens.refreshToken)

	denied := serveRequest(fixture.routes, logoutRequest)

	fixture.wantRefusal(t, denied, "missing access cookie")
	fixture.wantRenewable(t, tokens.refreshToken, userID)
}

func TestShouldHideSessionFailures(t *testing.T) {
	t.Run("should hide login read failure after deadline", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		loginRequest := fixture.withRoute(fixture.brokenRequest(t, loginPath, io.ErrUnexpectedEOF), "login")
		ctx := postgresstoretest.Expired(loginRequest.Context())

		failed := serveRequest(fixture.handlers.Login(), loginRequest.WithContext(ctx))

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
		fixture.exec(t, testlocks.BlockRefreshRevocation)

		failed := serveRequest(fixture.handlers.LogoutAll(), logoutRequest)

		fixture.wantHiddenFailure(t, failed, "logout_all", blockedRevocation)
	})
	t.Run("should hide failure without an error callback", func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		handlers := fixture.withoutErrorCallback(t)
		loginRequest := fixture.brokenRequest(t, loginPath, io.ErrUnexpectedEOF)

		failed := serveRequest(handlers.Login(), loginRequest)

		wantUnexpected(t, failed)
		fixture.wantLog(t, "ERROR", "request failed", "route", "login")
	})
}

func TestShouldReportEndedRequests(t *testing.T) {
	for _, row := range []struct {
		name    string
		failure error
		end     func(context.Context) context.Context
		want    func(*testing.T, response)
	}{
		{"should report failure after disconnect", fmt.Errorf("commit: %w", context.DeadlineExceeded), postgresstoretest.Canceled, wantNoResponse},
		{"should answer after deadline", context.DeadlineExceeded, postgresstoretest.Expired, wantUnexpected},
		{"should report cancelled work after deadline", context.Canceled, postgresstoretest.Expired, wantUnexpected},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{})
			fixture.store.failure = row.failure
			request := fixture.withRoute(fixture.logoutRequest(t, rand.Text()), "logout")
			ctx := row.end(request.Context())

			result := serveRequest(fixture.handlers.Logout(), request.WithContext(ctx))

			row.want(t, result)
			fixture.wantFailure(t, "logout", func(err error) bool { return errors.Is(err, row.failure) })
			fixture.wantCallbackContext(t, "logout")
		})
	}
}

func TestShouldIgnoreDisconnects(t *testing.T) {
	for _, row := range []struct {
		path         string
		transactions int64
	}{{loginPath, 0}, {logout, 1}} {
		t.Run("should ignore cancelled "+row.path, func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{})
			fixture.store.failure = fmt.Errorf("commit: %w", context.Canceled)
			request := fixture.brokenRequest(t, row.path, io.ErrUnexpectedEOF)
			ctx := postgresstoretest.Canceled(request.Context())

			cancelled := serveRequest(fixture.routes, request.WithContext(ctx))

			wantNoResponse(t, cancelled)
			fixture.wantQuiet(t)
			fixture.wantTransactions(t, row.transactions)
		})
	}
}

func TestShouldTimeOutSlowLogins(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	request := fixture.brokenRequest(t, loginPath, os.ErrDeadlineExceeded)
	ctx := postgresstoretest.Canceled(request.Context())

	slow := serveRequest(fixture.routes, request.WithContext(ctx))

	wantProblem(t, slow, http.StatusRequestTimeout, "Request body timed out", nil)
	fixture.wantQuiet(t)
}

func TestShouldReportFailedReplayRevocation(t *testing.T) {
	fixture, userID, tokens := signedInFixture(t)
	replay, cancelOnWrite := fixture.replayRequest(t, userID, tokens.refreshToken)
	fixture.clock.Advance(time.Minute)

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

	wantLogout(t, loggedOut)
	fixture.wantRevoked(t, victim.refreshToken)
}

func TestShouldLogoutRepeatedTokenOnce(t *testing.T) {
	fixture, _, tokens := signedInFixture(t)
	logoutRequest := fixture.logoutRequest(t, tokens.refreshToken, tokens.refreshToken, tokens.refreshToken)
	transactions := fixture.store.transactions.Load()

	loggedOut := serveRequest(fixture.handlers.Logout(), logoutRequest)

	wantLogout(t, loggedOut)
	fixture.wantTransactions(t, transactions+1)
	fixture.wantRevoked(t, tokens.refreshToken)
}

func TestShouldLimitDistinctLogoutTokens(t *testing.T) {
	const limit = 8
	t.Run("should accept eight different values", func(t *testing.T) {
		fixture, _, tokens := signedInFixture(t)
		logoutRequest := fixture.distinctLogoutRequest(t, tokens.refreshToken, limit)

		loggedOut := sendRequest(t, fixture.server.Client(), logoutRequest)

		wantLogout(t, loggedOut)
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

func TestShouldCountLoginAfterRequestChecks(t *testing.T) {
	fixture, userID, input := verifiedFixture(t)
	_, other := fixture.seedOther(t)
	handlers, _ := fixture.limitedHandlers(t)
	loginHandler := handlers.Login()
	body := credentials(t, input)
	crossSite := clientRequest(t, fixture.crossSiteRequest(t, loginPath, body), firstPeer)
	wrongMethod := clientRequest(t, newRequest(t, fixture, http.MethodGet, loginPath, ""), firstPeer)
	wrongMedia := clientRequest(t, fixture.unsupportedRequest(t, input), firstPeer)
	firstLogin := clientRequest(t, newRequest(t, fixture, http.MethodPost, loginPath, body), firstPeer)
	otherLogin := clientRequest(t, newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, other)), firstPeer)
	secondLogin := clientRequest(t, newRequest(t, fixture, http.MethodPost, loginPath, body), secondPeer)

	crossSiteResponse := serveRequest(loginHandler, crossSite)
	wrongMethodResponse := serveRequest(loginHandler, wrongMethod)
	wrongMediaResponse := serveRequest(loginHandler, wrongMedia)
	signedIn := serveRequest(loginHandler, firstLogin)
	denied := serveRequest(loginHandler, otherLogin)
	independent := serveRequest(loginHandler, secondLogin)

	if crossSiteResponse.status != http.StatusForbidden {
		t.Fatalf("cross-site got %d, want 403", crossSiteResponse.status)
	}
	if wrongMethodResponse.status != http.StatusMethodNotAllowed {
		t.Fatalf("GET got %d, want 405", wrongMethodResponse.status)
	}
	if wrongMediaResponse.status != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain got %d, want 415", wrongMediaResponse.status)
	}
	fixture.wantSessionGrant(t, signedIn, userID)
	if denied.status != http.StatusTooManyRequests {
		t.Fatalf("other account got %d, want 429", denied.status)
	}
	fixture.wantSessionGrant(t, independent, userID)
}

func TestShouldLeaveOtherRoutesUnlimited(t *testing.T) {
	fixture, userID, input := verifiedFixture(t)
	handlers, service := fixture.limitedHandlers(t)
	loginRequest := clientRequest(t, newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input)), firstPeer)
	signedIn := serveRequest(handlers.Login(), loginRequest)
	tokens := fixture.wantCookieGrant(t, signedIn, userID, sessionhttp.Config{}, time.Time{})
	signup := service.Limit(ratelimit.ActionSignup)(new(recordingHandler))
	protected := handlers.RequireUser(new(recordingHandler))
	signupRequest := clientRequest(t, newRequest(t, fixture, http.MethodPost, signupPath, ""), firstPeer)
	accessRequest := clientRequest(t, fixture.withCookie(t, protectedPath, accessName, tokens.access), firstPeer)
	refreshRequest := clientRequest(t, fixture.withCookie(t, refresh, refreshName, tokens.refreshToken), firstPeer)
	logoutAllRequest := clientRequest(t, fixture.withCookie(t, logoutAll, accessName, tokens.access), firstPeer)
	logoutRequest := clientRequest(t, newRequest(t, fixture, http.MethodPost, logout, ""), firstPeer)

	registered := serveRequest(signup, signupRequest)
	accessed := serveRequest(protected, accessRequest)
	renewed := serveRequest(handlers.Refresh(), refreshRequest)
	loggedOutAll := serveRequest(handlers.LogoutAll(), logoutAllRequest)
	loggedOut := serveRequest(handlers.Logout(), logoutRequest)

	if registered.status != http.StatusNoContent || accessed.status != http.StatusNoContent {
		t.Fatalf("signup %d, protected %d, want 204", registered.status, accessed.status)
	}
	wantGrant(t, renewed, userID)
	rotatedAccess, rotatedRefresh := wantCookies(t, renewed, sessionhttp.Config{}, time.Time{})
	wantRotation(t, tokens, sessionTokens{rotatedAccess, rotatedRefresh})
	wantLogout(t, loggedOutAll)
	wantLogout(t, loggedOut)
}
