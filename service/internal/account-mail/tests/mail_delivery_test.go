package accountmailtests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"

	accountmail "github.com/dahl-jar/go-auth/service/internal/account-mail"
	"github.com/dahl-jar/go-auth/service/internal/settings"
)

type transport func(*http.Request) (*http.Response, error)

func (send transport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	return send(request)
}

func mailSettings() settings.Config {
	return settings.Config{MailProvider: settings.Resend, AppBaseURL: "https://books.test", AppName: "A & <B>", MailFrom: "books@books.test", ResendAPIKey: []byte(rand.Text()), DeletionGracePeriod: 720 * time.Hour}
}

func verification() outbox.Message {
	return outbox.Message{ID: 42, Kind: outbox.KindEmailVerification, Recipient: "reader@example.test", Token: "a+&/?"}
}

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Location": {"https://other.test"}}}
}

type expectedMail struct{ kind, subject, heading, first, second, button, link, footer string }

func TestShouldSendAccountMail(t *testing.T) {
	for _, tc := range []expectedMail{
		{"email_verification", "Confirm your A & <B> email", "Confirm your email", "Welcome to A & <B>.", "Confirm this email address within 24 hours.", "Confirm email", "https://books.test/verify-email?token=a%2B%26%2F%3F", "If you did not sign up, ignore this email. No account will be created."},
		{"signup_attempt", "Someone tried to sign up with your email", "Someone tried to sign up with your email", "Someone used this email address to sign up for A & <B>, and you already have an account.", "If this was you, log in or reset your password. If it wasn't, you can ignore this email.", "Reset password", "https://books.test/forgot-password", "Your account and password stay unchanged."},
		{"password_reset", "Reset your A & <B> password", "Reset your password", "Someone asked to reset the password on this account.", "If that was you, reset it within 15 minutes.", "Reset password", "https://books.test/reset-password?token=a%2B%26%2F%3F", "If it was not you, ignore this email. Your password stays unchanged."},
		{"password_changed", "Your A & <B> password was changed", "Your password was changed", "The password on your A & <B> account was changed.", "If it was not you, reset your password now.", "Reset password", "https://books.test/forgot-password", "If you changed it, you can ignore this email."},
		{"account_deleted", "Your A & <B> account was deleted", "Your account was deleted", "You can no longer log in to A & <B>.", "Your account cannot be restored.", "", "", "We will remove your data after 30 days."},
	} {
		t.Run("should send the same "+tc.kind+" message on retry", func(t *testing.T) {
			config := mailSettings()
			message := verification()
			message.Kind = tc.kind
			var requests [][]byte
			send := transport(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || request.URL.String() != "https://api.resend.com/emails" || request.Header.Get("Authorization") != "Bearer "+string(config.ResendAPIKey) || request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Idempotency-Key") != fmt.Sprintf("go-auth-%x-42", sha256.Sum256([]byte(config.AppBaseURL))) {
					t.Error("wrong request or headers")
				}
				body, err := io.ReadAll(request.Body)
				requests = append(requests, body)
				return answer(http.StatusOK, `{"id":"sent"}`), err
			})
			publisher := accountmail.New(config, slog.New(slog.DiscardHandler), send, func() { t.Error("unexpected failure") })

			for range 2 {
				if err := publisher.Publish(t.Context(), message); err != nil {
					t.Fatal(err)
				}
			}

			if len(requests) != 2 || !bytes.Equal(requests[0], requests[1]) {
				t.Fatal("retry changed request body or count")
			}
			checkMail(t, requests[0], tc)
		})
	}
}

func checkMail(t *testing.T, body []byte, want expectedMail) {
	t.Helper()
	var payload struct {
		From, Subject, Text, HTML string
		To                        []string
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	paragraphs := []string{want.first, want.second}
	if want.link != "" {
		paragraphs = append(paragraphs, want.button+": "+want.link)
	}
	if payload.From != `"A & <B>" <books@books.test>` || len(payload.To) != 1 || payload.To[0] != "reader@example.test" || payload.Subject != want.subject || payload.Text != strings.Join(append(paragraphs, want.footer), "\n\n") {
		t.Errorf("wrong envelope for %s: %s", want.kind, payload.Text)
	}
	checkCard(t, payload.HTML, want)
}

func checkCard(t *testing.T, card string, want expectedMail) {
	t.Helper()
	for _, value := range []string{"A & <B>", want.heading, want.first, want.second, want.footer} {
		if !strings.Contains(card, html.EscapeString(value)) {
			t.Errorf("missing escaped %q", value)
		}
	}
	if want.link == "" {
		if strings.Contains(card, "href=") {
			t.Error("unexpected deletion link")
		}
		return
	}
	if strings.Count(card, `href="`+want.link+`"`) != 2 || !strings.Contains(card, ">"+want.button+"</a>") || !strings.Contains(card, ">"+want.link+"</a>") {
		t.Errorf("wrong HTML links for %s", want.kind)
	}
}

func TestShouldRejectOnlyMessageErrors(t *testing.T) {
	const unavailable = "mail provider unavailable"
	for _, tc := range []struct {
		name       string
		status     int
		body, want string
		timeout    time.Duration
	}{
		{"should retry transport errors", 0, "", unavailable, 0},
		{"should retry malformed answers", http.StatusOK, "{", unavailable, 0},
		{"should retry missing IDs", http.StatusAccepted, `{"id":""}`, unavailable, 0},
		{"should retry oversized answers", http.StatusOK, `{"id":"sent"}` + strings.Repeat(" ", 65536), unavailable, 0},
		{"should reject conflicting mail", http.StatusConflict, `{"name":"invalid_idempotent_request"}`, outbox.ErrMessageRejected.Error(), 0},
		{"should retry concurrent requests", http.StatusConflict, `{"name":"concurrent_idempotent_requests"}`, unavailable, 0},
		{"should refuse redirects", http.StatusTemporaryRedirect, "", unavailable, 0},
		{"should retry ambiguous errors", http.StatusUnprocessableEntity, `{"id":"sent","message":"private answer"}`, unavailable, 0},
		{"should stop send at caller deadline", http.StatusOK, `{"id":"sent"}`, unavailable, 30 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			config := mailSettings()
			message := verification()
			ctx := t.Context()
			if tc.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}
			calls, failures := 0, 0
			send := transport(func(request *http.Request) (*http.Response, error) {
				calls++
				if tc.timeout > 0 {
					select {
					case <-request.Context().Done():
						return nil, request.Context().Err()
					case <-time.After(500 * time.Millisecond):
						return answer(tc.status, tc.body), nil
					}
				}
				if tc.status == 0 {
					return nil, errors.New(message.Recipient + message.Token + string(config.ResendAPIKey))
				}
				return answer(tc.status, tc.body), nil
			})
			publisher := accountmail.New(config, slog.New(slog.NewJSONHandler(&logs, nil)), send, func() { failures++ })

			err := publisher.Publish(ctx, message)

			if err == nil || err.Error() != tc.want || errors.Is(err, outbox.ErrMessageRejected) != (tc.status == http.StatusConflict && tc.want != unavailable) || calls != 1 || failures != 1 || logs.Len() != 0 {
				t.Errorf("unexpected error, logs or attempts: %v, %q, %d calls, %d failures", err, logs.String(), calls, failures)
			}
		})
	}
}

func TestShouldKeepLinksOutOfLogs(t *testing.T) {
	var logs bytes.Buffer
	config := mailSettings()
	config.MailProvider = settings.Log
	publisher := accountmail.New(config, slog.New(slog.NewJSONHandler(&logs, nil)), transport(func(*http.Request) (*http.Response, error) { return nil, errors.New("unexpected send") }), func() { t.Error("unexpected failure") })

	err := publisher.Publish(t.Context(), verification())

	var record map[string]any
	if err != nil || json.Unmarshal(logs.Bytes(), &record) != nil || len(record) != 5 || record["time"] == nil || record["level"] != "INFO" || record["msg"] != "mail skipped" || record["message_id"] != float64(42) || record["kind"] != "email_verification" {
		t.Errorf("unexpected log: %q, error %v", logs.String(), err)
	}
}
