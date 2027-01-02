package httprequesttests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	httprequest "github.com/dahl-jar/go-auth/library/internal/http-request"
)

type sampleBody struct {
	Name string `json:"name"`
}

func wantProblem(t *testing.T, writer *httptest.ResponseRecorder, status int, detail, allow string) {
	t.Helper()
	if writer.Code != status {
		t.Fatalf("status %d, want %d", writer.Code, status)
	}
	wantHeader(t, writer, "Content-Type", "application/problem+json")
	wantHeader(t, writer, "Cache-Control", "no-store")
	if allow != "" {
		wantHeader(t, writer, "Allow", allow)
	} else {
		wantHeader(t, writer, "Allow")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, writer.Body.Bytes()); err != nil {
		t.Fatalf("invalid JSON body: %v", err)
	}
	want := fmt.Sprintf(`{"type":"about:blank","title":%q,"status":%d,"detail":%q}`, http.StatusText(status), status, detail)
	if compact.String() != want {
		t.Fatalf("body %s, want %s", compact.String(), want)
	}
}

func wantHeader(t *testing.T, writer *httptest.ResponseRecorder, name string, values ...string) {
	t.Helper()
	if !slices.Equal(writer.Header().Values(name), values) {
		t.Fatalf("header %s = %v, want %v", name, writer.Header().Values(name), values)
	}
}

func TestShouldRequireJSON(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		method      string
		contentType string
		called      bool
		status      int
		detail      string
		allow       string
	}{
		{"should accept charset parameter", http.MethodPost, "application/json; charset=utf-8", true, http.StatusNoContent, "", ""},
		{"should reject wrong media type", http.MethodPost, "text/plain", false, http.StatusUnsupportedMediaType, "Unsupported media type", ""},
		{"should reject wrong method", http.MethodGet, "application/json", false, http.StatusMethodNotAllowed, "Method not allowed", http.MethodPost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			called := false
			handler := httprequest.RequireJSON(http.MethodPost, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				called = true
				writer.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequestWithContext(t.Context(), tc.method, "/", nil)
			if tc.contentType != "" {
				request.Header.Set("Content-Type", tc.contentType)
			}
			writer := httptest.NewRecorder()

			handler.ServeHTTP(writer, request)

			if called != tc.called {
				t.Fatalf("next called=%t, want %t", called, tc.called)
			}
			if tc.called {
				if writer.Code != tc.status {
					t.Fatalf("status %d, want %d", writer.Code, tc.status)
				}
				return
			}
			wantProblem(t, writer, tc.status, tc.detail, tc.allow)
		})
	}
}

func TestShouldReadJSON(t *testing.T) {
	t.Parallel()
	const valid = `{"name":"a"}`
	for _, tc := range []struct {
		name     string
		body     string
		limit    int64
		accepted bool
		status   int
		detail   string
		wantName string
	}{
		{"should accept an object after whitespace", " \t\r\n" + valid, 0, true, http.StatusOK, "", "a"},
		{"should reject null", " null", 0, false, http.StatusBadRequest, "Malformed request body", ""},
		{"should reject truncated JSON", `{"name":"a"`, 0, false, http.StatusBadRequest, "Malformed request body", ""},
		{"should reject unknown member", `{"name":"a","extra":true}`, 0, false, http.StatusBadRequest, "Malformed request body", ""},
		{"should reject trailing text", valid + "!", 0, false, http.StatusBadRequest, "Malformed request body", ""},
		{"should reject second object", valid + "{}", 0, false, http.StatusBadRequest, "Malformed request body", ""},
		{"should reject oversized body", valid + " ", int64(len(valid)), false, http.StatusRequestEntityTooLarge, "Request body too large", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			limit := tc.limit
			if limit == 0 {
				limit = int64(len(tc.body))
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(tc.body))
			writer := httptest.NewRecorder()
			var got sampleBody

			accepted, err := httprequest.ReadJSON(writer, request, limit, &got)

			if err != nil || accepted != tc.accepted {
				t.Fatalf("body %q: accepted=%t err=%v, want %t nil", tc.body, accepted, err, tc.accepted)
			}
			if tc.accepted {
				if writer.Code != tc.status || got.Name != tc.wantName {
					t.Fatalf("status=%d name=%q, want %d %q", writer.Code, got.Name, tc.status, tc.wantName)
				}
				return
			}
			wantProblem(t, writer, tc.status, tc.detail, "")
		})
	}
}
