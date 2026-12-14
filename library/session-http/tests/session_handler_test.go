package sessionhttptests

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

func (f *fixture) wantJar(t *testing.T, path string, want map[string]string) {
	t.Helper()
	req := request(t, f, http.MethodGet, path, "")
	cookies := f.client.Jar.Cookies(req.URL)
	if len(cookies) != len(want) {
		t.Fatalf("unexpected cookie count on %s", path)
	}
	for _, c := range cookies {
		if value, ok := want[c.Name]; !ok || c.Value != value {
			t.Fatalf("unexpected cookie on %s", path)
		}
		delete(want, c.Name)
	}
}

func TestShouldIssueSessionCookies(t *testing.T) {
	f, id, input := verifiedFixture(t)
	body := strings.Replace(credentials(t, input), `,"remember":false`, "", 1)
	req := request(t, f, http.MethodPost, loginPath, body)
	got := send(t, f.client, req)
	tokens := f.wantSessionGrant(t, got, id)
	f.wantJar(t, protectedPath, map[string]string{accessName: tokens.access})
	f.wantJar(t, refresh, map[string]string{accessName: tokens.access, refreshName: tokens.renew})
}

func (f *fixture) post(t *testing.T, path string) response {
	t.Helper()
	return send(t, f.client, request(t, f, http.MethodPost, path, ""))
}

func wantRotation(t *testing.T, first, next pair) {
	t.Helper()
	if first.access == next.access || first.renew == next.renew {
		t.Fatal("rotation reused a token")
	}
}

func TestShouldPreserveRememberedDeadline(t *testing.T) {
	f, id, input := verifiedFixture(t)
	input.Remember = true
	expires := f.now().Add(rememberedLife)
	config := sessionhttp.Config{}
	signedIn := login(t, f, f.client, input)
	first := f.wantCookieGrant(t, signedIn, id, config, expires)
	f.advance(time.Minute)
	rotated := f.post(t, refresh)
	next := f.wantCookieGrant(t, rotated, id, config, expires)
	wantRotation(t, first, next)
	renewed := f.post(t, refresh)
	last := f.wantCookieGrant(t, renewed, id, config, expires)
	wantRotation(t, next, last)
}

func TestShouldRotateSessionCookies(t *testing.T) {
	config := sessionhttp.Config{SameSite: http.SameSiteLaxMode, AccessCookieName: "sid", RefreshCookieName: "__Host-renew", RefreshPath: "/"}
	f := newFixture(t, config)
	id, input := f.seed(t, mocks.Verified)
	signedIn := login(t, f, f.client, input)
	first := f.wantCookieGrant(t, signedIn, id, config, time.Time{})
	rotated := f.post(t, refresh)
	next := f.wantCookieGrant(t, rotated, id, config, time.Time{})
	wantRotation(t, first, next)
	wantLogout(t, f.post(t, logout), config)
	f.wantJar(t, refresh, nil)
}

func TestShouldHideLoginFailureReason(t *testing.T) {
	f, _, unknown := verifiedFixture(t)
	_, pending := f.seed(t, mocks.Unverified)
	unknown.Identifier = rand.Text()
	reference := request(t, f, http.MethodPost, loginPath, credentials(t, unknown))
	baseline := record(f.handlers.Login(), reference)
	wantProblem(t, baseline, http.StatusUnauthorized, invalid, nil)
	f.wantQuiet(t)
	var headers bytes.Buffer
	must(t, baseline.header.Write(&headers))
	req := request(t, f, http.MethodPost, loginPath, credentials(t, pending))
	got := record(f.handlers.Login(), req)
	wantProblem(t, got, http.StatusUnauthorized, invalid, nil)
	f.wantQuiet(t)
	var raw bytes.Buffer
	must(t, got.header.Write(&raw))
	if !bytes.Equal(raw.Bytes(), headers.Bytes()) || !bytes.Equal(got.body, baseline.body) {
		t.Fatal("login responses differ")
	}
	rows, err := f.pool.Query(t.Context(), mocks.ReadRefreshTokenIDs)
	must(t, err)
	defer rows.Close()
	if rows.Next() {
		t.Fatal("failed login created a session")
	}
	must(t, rows.Err())
}

func (f *fixture) wantBadRefresh(t *testing.T, token string) {
	t.Helper()
	got := f.action(t, refresh, token)
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	f.wantQuiet(t)
}

func TestShouldClearInvalidRefreshCookies(t *testing.T) {
	for name, token := range map[string]string{"missing": "", "random": rand.Text()} {
		t.Run("should clear "+name+" refresh", func(t *testing.T) {
			f := newFixture(t, sessionhttp.Config{})
			f.wantBadRefresh(t, token)
		})
	}
}

func TestShouldEndOnlyTheSelectedSession(t *testing.T) {
	f, id, input := verifiedFixture(t)
	first := f.start(t, id, input)
	second := f.start(t, id, input)
	wantLogout(t, f.action(t, logout, first.renew), sessionhttp.Config{})
	f.wantBadRefresh(t, first.renew)
	f.wantSessionGrant(t, f.action(t, refresh, second.renew), id)
}

func TestShouldClearCookiesWithoutAnActiveSession(t *testing.T) {
	f := newFixture(t, sessionhttp.Config{})
	got := f.action(t, logout, "")
	wantLogout(t, got, sessionhttp.Config{})
	f.wantQuiet(t)
}

func TestShouldEndAllUserSessions(t *testing.T) {
	f, id, input := verifiedFixture(t)
	otherID, otherInput := f.seedOther(t)
	first := f.start(t, id, input)
	second := f.start(t, id, input)
	other := f.start(t, otherID, otherInput)
	req := f.withCookie(t, logoutAll, accessName, first.access)
	wantLogout(t, send(t, f.server.Client(), req), sessionhttp.Config{})
	f.wantBadRefresh(t, first.renew)
	f.wantBadRefresh(t, second.renew)
	f.wantSessionGrant(t, f.action(t, refresh, other.renew), otherID)
}

func TestShouldRequireAccessForLogoutEverywhere(t *testing.T) {
	f, id, input := verifiedFixture(t)
	tokens := f.start(t, id, input)
	f.wantRefusal(t, f.withCookie(t, logoutAll, refreshName, tokens.renew), missingAccess)
	f.wantSessionGrant(t, f.action(t, refresh, tokens.renew), id)
}

func blockedRevocation(err error) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pg.ConstraintName == "no_revoke"
}

func (f *fixture) closedPool(t *testing.T) func(error) bool {
	t.Helper()
	f.pool.Close()
	_, cause := f.pool.Acquire(t.Context())
	if cause == nil {
		t.Fatal("closed pool accepted acquisition")
	}
	return func(err error) bool { return errors.Is(err, cause) }
}

func (f *fixture) wantHidden(t *testing.T, handler http.Handler, req *http.Request, route string, match func(error) bool) {
	t.Helper()
	f.resetReports()
	before := f.calls.Load()
	type requestKey struct{}
	ctx := context.WithValue(req.Context(), requestKey{}, route)
	got := record(handler, req.WithContext(ctx))
	wantProblem(t, got, http.StatusInternalServerError, unexpected, nil)
	if f.calls.Load() != before {
		t.Fatal("failed request reached protected code")
	}
	f.wantFailure(t, route, match)
	if f.errorContext.Value(requestKey{}) != route {
		t.Fatal("error callback lost request value")
	}
}

func TestShouldHideSessionFailures(t *testing.T) {
	t.Run("should hide login read failure", func(t *testing.T) {
		f := newFixture(t, sessionhttp.Config{})
		req := request(t, f, http.MethodPost, loginPath, "")
		req.Body = io.NopCloser(new(failingBody))
		f.wantHidden(t, f.handlers.Login(), req, "login", func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) })
	})
	for _, tc := range []struct{ path, route string }{
		{loginPath, "login"}, {refresh, "refresh"}, {logout, "logout"}, {protectedPath, "require_user"},
	} {
		t.Run("should hide closed pool on "+tc.route, func(t *testing.T) {
			f, id, input := verifiedFixture(t)
			tokens := f.start(t, id, input)
			req := f.withCookie(t, tc.path, refreshName, tokens.renew)
			if tc.path == loginPath {
				req = request(t, f, http.MethodPost, loginPath, credentials(t, input))
			}
			if tc.path == protectedPath {
				req = f.withCookie(t, tc.path, accessName, tokens.access)
			}
			f.wantHidden(t, f.server.Config.Handler, req, tc.route, f.closedPool(t))
		})
	}
	t.Run("should hide failed logout everywhere", func(t *testing.T) {
		f, id, input := verifiedFixture(t)
		tokens := f.start(t, id, input)
		f.exec(t, mocks.BlockTokenRevocation)
		req := f.withCookie(t, logoutAll, accessName, tokens.access)
		f.wantHidden(t, f.handlers.LogoutAll(), req, "logout_all", blockedRevocation)
	})
	t.Run("should hide failure without an error callback", func(t *testing.T) {
		f := newFixture(t, sessionhttp.Config{})
		h, err := sessionhttp.NewHandlers(sessionhttp.Config{
			Sessions: f.sessions, RefreshPath: refreshPath,
			Logger: slog.New(slog.NewJSONHandler(&f.logs, nil)),
		})
		must(t, err)
		req := request(t, f, http.MethodPost, loginPath, "")
		req.Body = io.NopCloser(new(failingBody))
		got := record(h.Login(), req)
		wantProblem(t, got, http.StatusInternalServerError, unexpected, nil)
		f.wantLog(t, "ERROR", "request failed", "route", "login")
	})
}

func TestShouldIgnoreCancelledFailures(t *testing.T) {
	f, id, input := verifiedFixture(t)
	tokens := f.start(t, id, input)
	read := request(t, f, http.MethodPost, loginPath, "")
	read.Body = io.NopCloser(new(failingBody))
	requests := map[string]*http.Request{
		"body read": read,
		"login":     request(t, f, http.MethodPost, loginPath, credentials(t, input)),
		"lookup":    f.withCookie(t, protectedPath, accessName, tokens.access),
	}
	f.pool.Close()
	for name, req := range requests {
		t.Run("should ignore cancelled "+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(req.Context())
			cancel()
			f.resetReports()
			got := record(f.server.Config.Handler, req.WithContext(ctx))
			if len(got.body) != 0 || len(got.header) != 0 || f.calls.Load() != 0 {
				t.Fatal("cancelled request wrote a response or reached next")
			}
			f.wantQuiet(t)
		})
	}
}

type cancelOnStatus struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w cancelOnStatus) WriteHeader(status int) {
	w.cancel()
	w.ResponseRecorder.WriteHeader(status)
}

func TestShouldReportFailedReplayRevocation(t *testing.T) {
	f, id, input := verifiedFixture(t)
	first := f.start(t, id, input)
	f.wantSessionGrant(t, f.action(t, refresh, first.renew), id)
	f.exec(t, mocks.BlockTokenRevocation)
	f.resetReports()
	req := f.withCookie(t, refresh, refreshName, first.renew)
	type requestKey struct{}
	parent := context.WithValue(req.Context(), requestKey{}, id)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	w := cancelOnStatus{httptest.NewRecorder(), cancel}
	f.handlers.Refresh().ServeHTTP(w, req.WithContext(ctx))
	got := response{w.Code, w.Header(), w.Body.Bytes()}
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	f.wantFailure(t, "refresh", func(err error) bool { return errors.Is(err, session.ErrInvalidRefreshToken) && blockedRevocation(err) })
	if f.errorContext.Value(requestKey{}) != id {
		t.Fatal("replay callback lost request value")
	}
	if f.errorContext.Err() != nil {
		t.Fatal("replay callback inherited cancellation")
	}
}

func (f *fixture) seedOther(t *testing.T) (int64, session.LoginInput) {
	t.Helper()
	return f.seed(t, func(hash string) postgresstoretest.User {
		user := mocks.Verified(hash)
		user.Username = "other"
		user.Email = "other@example.test"
		return user
	})
}

func TestShouldRejectDuplicateRefreshCookies(t *testing.T) {
	f, id, input := verifiedFixture(t)
	otherID, otherInput := f.seedOther(t)
	victim := f.start(t, id, input)
	other := f.start(t, otherID, otherInput)
	req := f.withCookie(t, refresh, refreshName, other.renew)
	req.AddCookie(&http.Cookie{Name: refreshName, Value: victim.renew})
	got := send(t, f.server.Client(), req)
	wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
	f.wantQuiet(t)
	renewed := f.action(t, refresh, victim.renew)
	f.wantSessionGrant(t, renewed, id)
	unchanged := f.action(t, refresh, other.renew)
	f.wantSessionGrant(t, unchanged, otherID)
}

func TestShouldLogoutEveryRefreshCookie(t *testing.T) {
	f, id, input := verifiedFixture(t)
	victim := f.start(t, id, input)
	req := f.withCookie(t, logout, refreshName, rand.Text())
	req.AddCookie(&http.Cookie{Name: refreshName, Value: victim.renew})
	got := send(t, f.server.Client(), req)
	wantLogout(t, got, sessionhttp.Config{})
	f.wantBadRefresh(t, victim.renew)
}

type logoutStore struct {
	session.Store
	limit        bool
	transactions int
}

func (s *logoutStore) InTransaction(ctx context.Context, work func(session.Tx) error) error {
	if s.limit {
		s.transactions++
		if s.transactions > 1 {
			return errors.New("repeated logout transaction")
		}
	}
	return s.Store.InTransaction(ctx, work)
}

func TestShouldLogoutRepeatedTokenOnce(t *testing.T) {
	f, id, input := verifiedFixture(t)
	token := f.start(t, id, input).renew
	req := f.withCookie(t, logout, refreshName, token)
	req.AddCookie(&http.Cookie{Name: refreshName, Value: token})
	req.AddCookie(&http.Cookie{Name: refreshName, Value: token})
	f.store.limit = true
	got := record(f.handlers.Logout(), req)
	f.store.limit = false
	wantLogout(t, got, sessionhttp.Config{})
	f.wantBadRefresh(t, token)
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
			f, id, input := verifiedFixture(t)
			token := f.start(t, id, input).renew
			req := f.withCookie(t, logout, refreshName, token)
			req.AddCookie(&http.Cookie{Name: refreshName})
			for i := 1; i < tc.count; i++ {
				req.AddCookie(&http.Cookie{Name: refreshName, Value: rand.Text()})
			}
			got := send(t, f.server.Client(), req)
			if tc.count == limit {
				wantLogout(t, got, sessionhttp.Config{})
				f.wantBadRefresh(t, token)
				return
			}
			wantProblem(t, got, http.StatusBadRequest, "Too many refresh cookies", nil)
			f.wantSessionGrant(t, f.action(t, refresh, token), id)
		})
	}
}
