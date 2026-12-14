package sessionhttptests

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

const (
	missingAccess = "missing access cookie"
	invalidAccess = "invalid access token"
	fetchSite     = "Sec-Fetch-Site"
	crossSite     = "cross-site"
)

const parentKey = "userID"

type parentContext struct {
	context.Context
	id int64
}

func (p parentContext) Value(key any) any {
	if key == parentKey {
		return p.id
	}
	return p.Context.Value(key)
}

func TestShouldPassVerifiedUserID(t *testing.T) {
	f, id, input := verifiedFixture(t)
	const customName = "sid"
	custom := f.build(t, sessionhttp.Config{AccessCookieName: customName})
	tokens := f.start(t, id, input)
	customReq := f.withCookie(t, protectedPath, customName, tokens.access)
	parent := parentContext{customReq.Context(), id + 1}
	customReq = customReq.WithContext(parent)
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		owner, ok := sessionhttp.UserID(r.Context())
		if !ok || owner != id || r.Context().Value(parentKey) != id+1 {
			t.Fatal("lost verified ID or parent value")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	result := record(custom.RequireUser(next), customReq)
	if owner, ok := sessionhttp.UserID(parent); ok || owner != 0 || calls != 1 || result.status != http.StatusNoContent {
		t.Fatal("custom cookie or original context mismatch")
	}
	req := f.withCookie(t, protectedPath, accessName, tokens.access)
	if _, ok := sessionhttp.UserID(req.Context()); ok {
		t.Fatal("unexpected user before authentication")
	}
	got := send(t, f.server.Client(), req)
	if f.calls.Load() != 1 || got.status != http.StatusOK || string(got.body) != strconv.FormatInt(id, userIDBase) {
		t.Fatal("protected handler did not receive the verified user once")
	}
}

func (f *fixture) wantRefusal(t *testing.T, req *http.Request, reason string) {
	t.Helper()
	f.resetReports()
	before := f.calls.Load()
	got := record(f.server.Config.Handler, req)
	wantProblem(t, got, http.StatusUnauthorized, required, nil)
	f.wantLog(t, "DEBUG", "refused request", "reason", reason)
	if len(f.causes) != 0 || f.calls.Load() != before {
		t.Fatal("refusal reached callback or protected handler")
	}
}

func TestShouldDenyInvalidAccess(t *testing.T) {
	for _, tc := range []struct{ name, token, reason string }{
		{"missing cookie", "", missingAccess},
		{"malformed token", "malformed", invalidAccess},
	} {
		t.Run("should deny "+tc.name, func(t *testing.T) {
			f := newFixture(t, sessionhttp.Config{})
			req := f.withCookie(t, protectedPath, accessName, tc.token)
			f.wantRefusal(t, req, tc.reason)
		})
	}
	t.Run("should deny old credential version", func(t *testing.T) {
		f, id, input := verifiedFixture(t)
		tokens := f.start(t, id, input)
		f.exec(t, mocks.BumpCredentialVersion, id)
		req := f.withCookie(t, protectedPath, accessName, tokens.access)
		f.wantRefusal(t, req, invalidAccess)
	})
}

func TestShouldRejectDuplicateAccessCookies(t *testing.T) {
	config := sessionhttp.Config{AccessCookieName: "sid"}
	f := newFixture(t, config)
	id, input := f.seed(t, mocks.Verified)
	otherID, otherInput := f.seedOther(t)
	first := f.wantCookieGrant(t, login(t, f, f.newClient(t), input), id, config, time.Time{})
	second := f.wantCookieGrant(t, login(t, f, f.newClient(t), otherInput), otherID, config, time.Time{})

	for _, path := range []string{protectedPath, logoutAll} {
		t.Run("should refuse duplicate cookies on "+path, func(t *testing.T) {
			req := f.withCookie(t, path, config.AccessCookieName, first.access)
			req.AddCookie(&http.Cookie{Name: config.AccessCookieName, Value: second.access})
			f.wantRefusal(t, req, invalidAccess)
		})
	}

	f.wantCookieGrant(t, f.action(t, refresh, first.renew), id, config, time.Time{})
	f.wantCookieGrant(t, f.action(t, refresh, second.renew), otherID, config, time.Time{})
}

func TestShouldRejectCrossSiteRequests(t *testing.T) {
	f, id, input := verifiedFixture(t)
	signedIn := login(t, f, f.client, input)
	f.wantSessionGrant(t, signedIn, id)
	for _, path := range []string{loginPath, refresh, logout, logoutAll, protectedPath} {
		t.Run("should refuse cross-site POST "+path, func(t *testing.T) {
			req := request(t, f, http.MethodPost, path, credentials(t, input))
			req.Header.Set(fetchSite, crossSite)
			if path == logoutAll {
				req.Header.Del(contentType)
			}
			for _, cookie := range f.client.Jar.Cookies(req.URL) {
				req.AddCookie(cookie)
			}
			got := record(f.server.Config.Handler, req)
			wantProblem(t, got, http.StatusForbidden, "Cross-origin request refused", nil)
			f.wantQuiet(t)
			if f.calls.Load() != 0 {
				t.Fatal("cross-site request reached protected code")
			}
		})
	}
}

func TestShouldAllowTrustedOrigins(t *testing.T) {
	origins := []string{trusted}
	f := newFixture(t, sessionhttp.Config{TrustedOrigins: origins})
	origins[0] = ""
	id, input := f.seed(t, mocks.Verified)
	req := request(t, f, http.MethodPost, loginPath, credentials(t, input))
	req.Header.Set("Origin", trusted)
	req.Header.Set(fetchSite, crossSite)
	signedIn := send(t, f.client, req)
	f.wantSessionGrant(t, signedIn, id)
	protected := request(t, f, http.MethodPost, protectedPath, "")
	protected.Header.Set("Origin", trusted)
	protected.Header.Set(fetchSite, crossSite)
	got := send(t, f.client, protected)
	if f.calls.Load() != 1 || got.status != http.StatusOK || string(got.body) != strconv.FormatInt(id, userIDBase) {
		t.Fatal("trusted request did not reach protected handler")
	}
}
