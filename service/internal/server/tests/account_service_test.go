package servertests

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type mailbox struct {
	captured chan []byte
	release  chan struct{}
	finished chan error
	status   int
	body     string
}

func newMailbox(status int, body string) *mailbox {
	return &mailbox{
		captured: make(chan []byte, 1),
		release:  make(chan struct{}),
		finished: make(chan error, 1),
		status:   status,
		body:     body,
	}
}

func (box *mailbox) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	ctx := request.Context()
	select {
	case box.captured <- body:
	default:
	}
	select {
	case <-box.release:
		select {
		case box.finished <- ctx.Err():
		default:
		}
		return &http.Response{StatusCode: box.status, Body: io.NopCloser(strings.NewReader(box.body))}, nil
	case <-ctx.Done():
		select {
		case box.finished <- ctx.Err():
		default:
		}
		return nil, ctx.Err()
	}
}

func TestShouldFinishActiveMailOnShutdown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body         string
		status, rows, held int
	}{
		{"should remove delivered mail", `{"id":"sent"}`, http.StatusOK, 0, 0},
		{"should keep failed mail leased", "", http.StatusServiceUnavailable, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture, box, release := register(t, tc.status, tc.body)

			fixture.stopListeners(t)
			runningBeforeRelease := fixture.running()
			release()
			err := fixture.result()

			if !runningBeforeRelease {
				t.Fatal("server returned before active mail finished")
			}
			must(t, err)
			box.wantFinished(t)
			fixture.wantMail(t, tc.rows, tc.held)
		})
	}
}

func TestShouldMountAccountRoutes(t *testing.T) {
	t.Parallel()
	box := newMailbox(http.StatusServiceUnavailable, "")
	close(box.release)
	fixture := startWithMail(t, box, 0)
	_, credentials := fixture.addUser(t)
	session := send(loginRequest(t, fixture.app+"/accounts/login", credentials))
	must(t, session.err)
	for _, tc := range []struct {
		name, method, route, body string
		status                    int
		detail                    string
		expectMailFailure         bool
	}{
		{"should mount register", http.MethodPost, "/accounts/register", `{"email":"new@example.test"}`, http.StatusNoContent, "", true},
		{"should mount verify email", http.MethodPost, "/accounts/verify-email", `{"token":"bad","username":"validuser","password":"ValidPassword1!"}`, http.StatusBadRequest, "Invalid or expired link", false},
		{"should mount forgot password", http.MethodPost, "/accounts/forgot-password", `{"email":"bad"}`, http.StatusBadRequest, "Invalid email address", false},
		{"should mount reset password", http.MethodPost, "/accounts/reset-password", `{"token":"bad","newPassword":"ValidPassword1!"}`, http.StatusBadRequest, "Invalid or expired link", false},
		{"should mount change password", http.MethodPut, "/accounts/password", `{"currentPassword":"wrong","newPassword":"ValidPassword1!"}`, http.StatusBadRequest, "Current password is incorrect", false},
		{"should mount delete profile", http.MethodDelete, "/accounts/profile", `{"currentPassword":"wrong"}`, http.StatusBadRequest, "Current password is incorrect", false},
		{"should mount read profile", http.MethodGet, "/accounts/profile", "", http.StatusOK, `"email":"user@example.test"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			request := fixture.accountRequest(t, tc.method, tc.route, tc.body, session.cookies)

			response := send(request)

			must(t, response.err)
			wantStatus(t, response.status, tc.status)
			if tc.detail != "" && !strings.Contains(response.body, tc.detail) {
				t.Fatalf("body = %q, want %q", response.body, tc.detail)
			}
			if tc.expectMailFailure {
				fixture.wantMailFailure(t, box)
			}
		})
	}
}

func TestShouldListProfileMethods(t *testing.T) {
	t.Parallel()
	fixture := start(t)

	response := send(fixture.accountRequest(t, http.MethodPatch, "/accounts/profile", "", nil))

	must(t, response.err)
	wantStatus(t, response.status, http.StatusMethodNotAllowed)
	if response.allow != "DELETE, GET, HEAD" {
		t.Fatalf("Allow = %q", response.allow)
	}
}

func register(t *testing.T, status int, body string) (*fixture, *mailbox, func()) {
	t.Helper()
	box := newMailbox(status, body)
	fixture := startWithMail(t, box, 0)
	release := sync.OnceFunc(func() { close(box.release) })
	t.Cleanup(release)
	response := send(loginRequest(t, fixture.app+"/accounts/register", `{"email":"user@example.test"}`))
	must(t, response.err)
	wantStatus(t, response.status, http.StatusNoContent)
	box.wantVerificationLink(t)
	return fixture, box, release
}

func (box *mailbox) wantVerificationLink(t *testing.T) {
	t.Helper()
	select {
	case body := <-box.captured:
		if !bytes.Contains(body, []byte("https://example.test/verify-email?token=")) {
			t.Fatal("missing verification link")
		}
	case <-time.After(requestTimeout):
		t.Fatal("verification mail did not start")
	}
}

func (fixture *fixture) stopListeners(t *testing.T) {
	t.Helper()
	fixture.cancel()
	waitForClose(t, fixture.app)
	waitForClose(t, fixture.metrics)
}

func (box *mailbox) wantFinished(t *testing.T) {
	t.Helper()
	select {
	case err := <-box.finished:
		must(t, err)
	default:
		t.Fatal("server returned before mail finished")
	}
}

func (fixture *fixture) wantMailFailure(t *testing.T, box *mailbox) {
	t.Helper()
	box.wantVerificationLink(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, metrics := get(t, fixture.metrics+"/metrics")
		wantStatus(t, status, http.StatusOK)
		if hasMailFailure(metrics) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("missing mail publish failure metric:\n%s", metrics)
		case <-ticker.C:
		}
	}
}

func hasMailFailure(metrics string) bool {
	const prefix = "go_auth_mail_publish_failures_total "
	for line := range strings.SplitSeq(metrics, "\n") {
		if count, found := strings.CutPrefix(line, prefix); found {
			return count != "0"
		}
	}
	return false
}

func (fixture *fixture) wantMail(t *testing.T, total, leased int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	var rows, held int
	must(t, fixture.pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE attempt_count=1 AND next_attempt_at>now()) FROM outbox`).Scan(&rows, &held))
	if rows != total || held != leased {
		t.Fatalf("outbox rows %d, leased %d, want %d and %d", rows, held, total, leased)
	}
}

func TestShouldRemoveOverdueAccounts(t *testing.T) {
	fixture := startWithMail(t, nil, 50*time.Millisecond)
	fixture.seedExpired(t)

	users, remaining := fixture.waitForCleanup(t)

	if users != 1 || remaining != "recent" {
		t.Fatalf("remaining users %d, username %q", users, remaining)
	}
}

func (fixture *fixture) seedExpired(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	_, err := fixture.pool.Exec(ctx, `
 INSERT INTO app_user(username,email,password_hash,deleted_at)
 SELECT 'old'||id,id||'@example.test','unused',now()-interval '31 days' FROM generate_series(1,1001) id;
 INSERT INTO app_user(username,email,password_hash,deleted_at) VALUES ('recent','recent@example.test','unused',now()-interval '1 day');
 INSERT INTO verification_token(token_hash,email,issued_at,expires_at)
 VALUES ('expired','user@example.test',now()-interval '2 days',now()-interval '1 day');
 INSERT INTO password_reset_token(token_hash,user_id,issued_at,expires_at)
 SELECT 'expired',user_id,now()-interval '2 days',now()-interval '1 day' FROM app_user WHERE username='recent'`)
	must(t, err)
}

func (fixture *fixture) waitForCleanup(t *testing.T) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("overdue accounts or expired links remain")
		case <-ticker.C:
			var users, links int
			var remaining string
			err := fixture.pool.QueryRow(ctx, `SELECT count(*),coalesce(min(username),''),(SELECT count(*) FROM verification_token)+(SELECT count(*) FROM password_reset_token) FROM app_user`).Scan(&users, &remaining, &links)
			must(t, err)
			if users <= 1 && links == 0 {
				return users, remaining
			}
		}
	}
}
