package profiletests

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/service/internal/profile"
)

func TestShouldReturnSignedInProfile(t *testing.T) {
	pool := postgresstoretest.NewPool(t)
	first := insertProfile(t, pool, postgresstoretest.User{Username: "first", Email: "first@example.org"})
	second := insertProfile(t, pool, postgresstoretest.User{Username: "second", Email: "second@example.org", EmailVerified: true})

	verified, _ := readProfile(t, pool, second)
	unverified, _ := readProfile(t, pool, first)

	wantAnswer(t, verified, http.StatusOK, "application/json", `{"data":{"username":"second","email":"second@example.org","emailVerified":true}}`)
	wantAnswer(t, unverified, http.StatusOK, "application/json", `{"data":{"username":"first","email":"first@example.org","emailVerified":false}}`)
}

func TestShouldRejectDeletedProfile(t *testing.T) {
	pool := postgresstoretest.NewPool(t)
	deleted := insertProfile(t, pool, postgresstoretest.User{Username: "deleted", Email: "deleted@example.org", Deleted: true})

	answer, _ := readProfile(t, pool, deleted)

	wantAnswer(t, answer, http.StatusUnauthorized, "application/problem+json", `{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication required"}`)
	if challenge := answer.Header().Get("WWW-Authenticate"); challenge != "Session" {
		t.Errorf("challenge = %q, want Session", challenge)
	}
}

func TestShouldHideProfileQueryErrors(t *testing.T) {
	pool := postgresstoretest.NewPool(t)
	pool.Close()

	answer, logs := readProfile(t, pool, 1)

	wantAnswer(t, answer, http.StatusInternalServerError, "application/problem+json", `{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal server error"}`)
	var record map[string]string
	if err := json.Unmarshal(logs, &record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "profile lookup failed" || record["error"] != "closed pool" {
		t.Errorf("lookup error log: %v", record)
	}
}

func insertProfile(t *testing.T, pool *pgxpool.Pool, user postgresstoretest.User) int64 {
	t.Helper()
	user.PasswordHash = "unused"
	user.CredentialVersion = 1
	return postgresstoretest.InsertUser(t, pool, user)
}

func readProfile(t *testing.T, pool *pgxpool.Pool, identifier int64) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	userID := func(context.Context) (int64, bool) { return identifier, true }
	answer := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/profile", nil)
	profile.NewHandler(pool, userID, logger).ServeHTTP(answer, request)
	return answer, logs.Bytes()
}

func wantAnswer(t *testing.T, answer *httptest.ResponseRecorder, status int, contentType, body string) {
	t.Helper()
	if answer.Code != status || answer.Header().Get("Cache-Control") != "no-store" || answer.Header().Get("Content-Type") != contentType || answer.Body.String() != body {
		t.Errorf("profile: %d %v %s, want %d no-store %s %s", answer.Code, answer.Header(), answer.Body, status, contentType, body)
	}
}
