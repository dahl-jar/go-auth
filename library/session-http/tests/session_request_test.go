package sessionhttptests

import (
	"io"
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
	f, id, input := verifiedFixture(t)
	signedIn := login(t, f, f.client, input)
	f.wantSessionGrant(t, signedIn, id)
	for _, path := range []string{loginPath, refresh, logout, logoutAll} {
		t.Run("should refuse GET "+path, func(t *testing.T) {
			req := request(t, f, http.MethodGet, path, "")
			got := send(t, f.client, req)
			wantProblem(t, got, http.StatusMethodNotAllowed, "Method not allowed", nil)
			wantHeader(t, got, "Allow", http.MethodPost)
			f.wantQuiet(t)
		})
	}
}

type failingBody struct {
	read bool
}

func (b *failingBody) Read([]byte) (int, error) {
	b.read = true
	return 0, io.ErrUnexpectedEOF
}

func TestShouldRequireJSON(t *testing.T) {
	f, id, input := verifiedFixture(t)
	for _, path := range []string{loginPath, refresh, logout, logoutAll} {
		t.Run("should accept charset on "+path, func(t *testing.T) {
			req := request(t, f, http.MethodPost, path, credentials(t, input))
			req.Header.Set(contentType, jsonType+"; charset=utf-8")
			body := new(failingBody)
			if path != loginPath {
				req.Body = io.NopCloser(body)
			}
			if path == logoutAll {
				tokens := f.start(t, id, input)
				req.AddCookie(&http.Cookie{Name: accessName, Value: tokens.access})
			}
			got := record(f.server.Config.Handler, req)
			if body.read {
				t.Fatal("action read a non-login body")
			}
			switch path {
			case loginPath:
				wantGrant(t, got, id)
			case refresh:
				wantProblem(t, got, http.StatusUnauthorized, invalid, &sessionhttp.Config{})
			case logout, logoutAll:
				wantLogout(t, got, sessionhttp.Config{})
			}
			f.resetReports()
		})
		types := map[string]string{"plain text": "text/plain"}
		if path == loginPath {
			types["missing"] = ""
		}
		for name, media := range types {
			t.Run("should reject "+name+" media type on "+path, func(t *testing.T) {
				body := ""
				if path == loginPath {
					body = credentials(t, input)
				}
				req := request(t, f, http.MethodPost, path, body)
				req.Header.Del(contentType)
				if media != "" {
					req.Header.Set(contentType, media)
				}
				got := record(f.server.Config.Handler, req)
				wantProblem(t, got, http.StatusUnsupportedMediaType, "Unsupported media type", nil)
				f.wantQuiet(t)
			})
		}
	}
}

func TestShouldAcceptSpaceOnlyPassword(t *testing.T) {
	f := newFixture(t, sessionhttp.Config{})
	id, input := f.seedWithPassword(t, mocks.Verified, strings.Repeat(" ", 20))
	f.start(t, id, input)
}

func TestShouldRejectMalformedLogin(t *testing.T) {
	f, _, input := verifiedFixture(t)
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
			req := request(t, f, http.MethodPost, loginPath, body)
			got := record(f.handlers.Login(), req)
			wantProblem(t, got, http.StatusBadRequest, "Malformed request body", nil)
			f.wantQuiet(t)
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
			f := newFixture(t, sessionhttp.Config{MaxBodyBytes: tc.configured})
			id, input := f.seed(t, mocks.Verified)
			valid := credentials(t, input)
			padded := valid + strings.Repeat(" ", tc.limit-len(valid))
			req := request(t, f, http.MethodPost, loginPath, padded)
			got := send(t, f.client, req)
			f.wantSessionGrant(t, got, id)
			oversized := map[string]string{"valid": padded + " "}
			if tc.configured == 0 {
				oversized["malformed"] = "!" + padded
			}
			for name, body := range oversized {
				t.Run("should reject oversized "+name+" JSON", func(t *testing.T) {
					req := request(t, f, http.MethodPost, loginPath, body)
					if name == "malformed" {
						req.ContentLength = unknownLength
					}
					got := record(f.handlers.Login(), req)
					wantProblem(t, got, http.StatusRequestEntityTooLarge, "Request body too large", nil)
					f.wantQuiet(t)
				})
			}
		})
	}
}
