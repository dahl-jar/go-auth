package sessionhttptests

import (
	"net/http"
	"strings"
	"testing"

	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/dahl-jar/go-auth/library/session-http/tests/mocks"
)

const (
	defaultLimit  = 4096
	customLimit   = 512
	unknownLength = -1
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

func TestShouldRequireJSON(t *testing.T) {
	fixture, _, input := verifiedFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll} {
		types := map[string]string{"plain text": "text/plain"}
		if path == loginPath {
			types["missing"] = ""
		}
		for name, media := range types {
			t.Run("should reject "+name+" media type on "+path, func(t *testing.T) {
				request := fixture.unsupportedRequest(t, path, media, input)

				got := serveRequest(fixture.routes, request)

				wantProblem(t, got, http.StatusUnsupportedMediaType, "Unsupported media type", nil)
				fixture.wantQuiet(t)
			})
		}
	}
}

func TestShouldAcceptCharsetParameter(t *testing.T) {
	t.Run("should sign in on "+loginPath, func(t *testing.T) {
		fixture, userID, input := verifiedFixture(t)
		request := newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input))
		request.Header.Set(contentType, jsonWithCharset)

		signedIn := serveRequest(fixture.routes, request)

		wantGrant(t, signedIn, userID)
	})
	t.Run("should reach the cookie check on "+refresh, func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		request, body := fixture.charsetRequest(t, refresh)

		rejected := serveRequest(fixture.routes, request)

		wantProblem(t, rejected, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
		wantUnreadBody(t, body)
	})
	t.Run("should log out on "+logout, func(t *testing.T) {
		fixture := newFixture(t, sessionhttp.Config{})
		request, body := fixture.charsetRequest(t, logout)

		loggedOut := serveRequest(fixture.routes, request)

		wantLogout(t, loggedOut, sessionhttp.Config{})
		wantUnreadBody(t, body)
	})
	t.Run("should log out on "+logoutAll, func(t *testing.T) {
		fixture, _, tokens := signedInFixture(t)
		request, body := fixture.charsetRequest(t, logoutAll)
		request.AddCookie(&http.Cookie{Name: accessName, Value: tokens.access})

		loggedOut := serveRequest(fixture.routes, request)

		wantLogout(t, loggedOut, sessionhttp.Config{})
		wantUnreadBody(t, body)
	})
}

func TestShouldAcceptSpaceOnlyPassword(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	userID, input := fixture.seedWithPassword(t, mocks.Verified, strings.Repeat(" ", 20))

	signedIn := login(t, fixture, fixture.newClient(t), input)

	fixture.wantSessionGrant(t, signedIn, userID)
}

func TestShouldRejectMalformedLogin(t *testing.T) {
	fixture, _, input := verifiedFixture(t)
	valid := credentials(t, input)
	prefix := strings.TrimSuffix(valid, "}")
	for name, body := range map[string]string{
		"truncated JSON":   prefix,
		"unknown member":   prefix + `,"extra":true}`,
		"trailing text":    valid + "!",
		"second object":    valid + "{}",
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
	for _, tc := range []struct {
		name       string
		limit      int
		configured int64
	}{
		{"default", defaultLimit, 0}, {"configured", customLimit, customLimit},
	} {
		t.Run("should enforce the "+tc.name+" limit", func(t *testing.T) {
			fixture := newFixture(t, sessionhttp.Config{MaxBodyBytes: tc.configured})
			userID, padded := fixture.paddedLogin(t, tc.limit)
			request := newRequest(t, fixture, http.MethodPost, loginPath, padded)

			got := sendRequest(t, fixture.client, request)

			fixture.wantSessionGrant(t, got, userID)

			oversized := map[string]string{"valid": padded + " "}
			if tc.configured == 0 {
				oversized["malformed"] = "!" + padded
			}
			for name, body := range oversized {
				t.Run("should reject oversized "+name+" JSON", func(t *testing.T) {
					request := newRequest(t, fixture, http.MethodPost, loginPath, body)
					if name == "malformed" {
						request.ContentLength = unknownLength
					}

					got := serveRequest(fixture.handlers.Login(), request)

					wantProblem(t, got, http.StatusRequestEntityTooLarge, "Request body too large", nil)
					fixture.wantQuiet(t)
				})
			}
		})
	}
}
