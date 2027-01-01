package servertests

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

	"github.com/dahl-jar/go-auth/service/internal/server"
)

func TestShouldConnectWithSpecialPassword(t *testing.T) {
	database := postgresstoretest.NewPool(t)
	config := specialPassword(t, database)

	pool, err := server.Open(t.Context(), config)
	if err != nil {
		t.Fatal("could not open pool")
	}
	defer pool.Close()
	if err := pool.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestShouldSeparateReadinessFromHealth(t *testing.T) {
	fixture := start(t)
	fixture.wantProbes(t, http.StatusOK)

	fixture.pool.Close()

	fixture.wantProbes(t, http.StatusServiceUnavailable)
}

func TestShouldServeProfileOnlyAtProfilePath(t *testing.T) {
	fixture := start(t)

	profileStatus, _ := get(t, fixture.app+"/accounts/profile")
	meStatus, _ := get(t, fixture.app+"/accounts/me")

	wantStatus(t, profileStatus, http.StatusUnauthorized)
	wantStatus(t, meStatus, http.StatusNotFound)
}

func TestShouldReturnProfileAfterLogin(t *testing.T) {
	fixture := start(t)
	_, credentials := fixture.addUser(t)
	session := send(loginRequest(t, fixture.app+"/accounts/login", credentials))
	must(t, session.err)

	profile := fixture.readProfile(t, session.cookies)

	wantStatus(t, profile.status, http.StatusOK)
	if profile.body != `{"data":{"username":"user","email":"user@example.test","emailVerified":true}}` {
		t.Fatalf("profile = %q", profile.body)
	}
}

func TestShouldKeepMetricsOffPublicPort(t *testing.T) {
	fixture := start(t)
	for _, path := range []string{"/missing", "/other"} {
		status, _ := get(t, fixture.app+path)
		wantStatus(t, status, http.StatusNotFound)
	}

	privateStatus, body := get(t, fixture.metrics+"/metrics")
	publicStatus, _ := get(t, fixture.app+"/metrics")

	wantStatus(t, privateStatus, http.StatusOK)
	wantStatus(t, publicStatus, http.StatusNotFound)
	for _, name := range []string{"go_auth_http_requests_total", "go_auth_http_request_duration_seconds_count"} {
		sample := name + `{method="GET",route="unknown",status="404"} 2`
		if !strings.Contains(body, "\n"+sample+"\n") || strings.Count(body, "\n"+name+"{") != 1 {
			t.Fatalf("expected one series: %s\n%s", sample, body)
		}
	}
}

func TestShouldLimitEachVisitorSeparately(t *testing.T) {
	fixture := start(t)
	address := fixture.app + "/accounts/login"
	const visitor = "127.0.0.2"
	for range 10 {
		wantStatus(t, login(t, address, visitor, ""), http.StatusBadRequest)
	}

	exhausted := login(t, address, visitor, "")
	forwarded := login(t, address, visitor, "198.51.100.1")
	other := login(t, address, "192.0.2.2", "")

	wantStatus(t, exhausted, http.StatusTooManyRequests)
	wantStatus(t, forwarded, http.StatusTooManyRequests)
	wantStatus(t, other, http.StatusBadRequest)
}

func TestShouldFinishActiveLoginOnShutdown(t *testing.T) {
	fixture := start(t)
	userID, release, response := fixture.blockLogin(t)

	fixture.cancel()
	waitForClose(t, fixture.app)
	waitForClose(t, fixture.metrics)
	release()

	answer := <-response
	if answer.err != nil {
		t.Fatal(answer.err)
	}
	wantStatus(t, answer.status, http.StatusOK)
	if answer.body != fmt.Sprintf(`{"userId":%d}`, userID) {
		t.Fatalf("incomplete login response: %q", answer.body)
	}
	fixture.finish(t)
}
