package sessionhttptests

import (
	"net/http"
	"strings"
	"testing"

	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

const (
	defaultLimit = 4096
	customLimit  = 512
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
	request := fixture.unsupportedRequest(t, input)

	got := serveRequest(fixture.routes, request)

	wantProblem(t, got, http.StatusUnsupportedMediaType, "Unsupported media type", nil)
	fixture.wantQuiet(t)
}

func TestShouldAcceptCharsetParameter(t *testing.T) {
	fixture, userID, input := verifiedFixture(t)
	request := newRequest(t, fixture, http.MethodPost, loginPath, credentials(t, input))
	request.Header.Set(contentType, jsonType+"; charset=utf-8")

	signedIn := serveRequest(fixture.routes, request)

	wantGrant(t, signedIn, userID)
}

func TestShouldAcceptSpaceOnlyPassword(t *testing.T) {
	fixture := newFixture(t, sessionhttp.Config{})
	userID, input := fixture.seedWithPassword(t, testsetup.VerifiedUser, strings.Repeat(" ", 20))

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
			if tc.configured == 0 {
				request := newRequest(t, fixture, http.MethodPost, loginPath, padded)

				got := sendRequest(t, fixture.client, request)

				fixture.wantSessionGrant(t, got, userID)
			}

			t.Run("should reject oversized valid JSON", func(t *testing.T) {
				request := newRequest(t, fixture, http.MethodPost, loginPath, padded+" ")

				got := serveRequest(fixture.handlers.Login(), request)

				wantProblem(t, got, http.StatusRequestEntityTooLarge, "Request body too large", nil)
				fixture.wantQuiet(t)
			})
		})
	}
}
