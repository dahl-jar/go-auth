package resettests

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"testing"
	"time"

	credentialstest "github.com/dahl-jar/go-auth/library/credentials/credentials-test"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

const (
	absentEmail    = "absent@example.com"
	queued         = "reset_queued"
	missing        = "token not found"
	expired        = "token expired"
	tokenLifetime  = 15 * time.Minute
	noticeLifetime = 24 * time.Hour
	shortCooldown  = 2 * time.Second
	raceTimeout    = 10 * time.Second
)

func seeded(t *testing.T) *credentialstest.Fixture {
	t.Helper()
	fixture := credentialstest.NewFixture(t)
	fixture.Seed(t)
	return fixture
}

func prepared(t *testing.T) (*credentialstest.Fixture, credentialstest.Snapshot, reset.Input) {
	t.Helper()
	fixture := seeded(t)
	before := fixture.Prepare(t)
	fixture.Clock.Advance(time.Second)
	return fixture, before, reset.Input{Token: opened(t, fixture), NewPassword: fixture.New}
}

func opened(t *testing.T, fixture *credentialstest.Fixture) string {
	t.Helper()
	sealer := testsetup.NewTokenSealer(t, fixture.SealKeys...)
	for _, row := range postgresstoretest.ReadOutboxRows(t, fixture.Pool) {
		if row.Kind == outbox.KindPasswordReset && row.Recipient == credentialstest.OwnerEmail {
			return testrows.OpenOutboxToken(t, sealer, row)
		}
	}
	t.Fatal("missing owner reset mail")
	return ""
}

func number(value int64) json.Number { return json.Number(strconv.FormatInt(value, 10)) }
func identified(line map[string]any, userID int64) map[string]any {
	if userID != 0 {
		line["user_id"] = number(userID)
	}
	return line
}

func accepted(outcome string, userID int64) map[string]any {
	return identified(map[string]any{"level": "INFO", "msg": "accepted password reset request", "outcome": outcome}, userID)
}

func refused(reason string, userID int64) map[string]any {
	return identified(map[string]any{"level": "WARN", "msg": "refused password reset", "reason": reason}, userID)
}

func success(userID int64) map[string]any {
	return identified(map[string]any{"level": "INFO", "msg": "reset password", "outcome": "reset"}, userID)
}

func wantReplacement(t *testing.T, fixture *credentialstest.Fixture, before credentialstest.Snapshot, input reset.Input, err error, lifetime time.Duration) {
	t.Helper()
	testlogs.WantError(t, err, nil)
	fixture.WantLog(t, success(fixture.UserID))
	fixture.WantReplacement(t, before, "", input.NewPassword, fixture.Clock.Now().Add(lifetime).UTC().Truncate(time.Microsecond))
}

func execute(t *testing.T, fixture *credentialstest.Fixture, query string, arguments ...any) {
	t.Helper()
	if _, err := fixture.Pool.Exec(t.Context(), query, arguments...); err != nil {
		t.Fatal(err)
	}
}

func databaseState(t *testing.T, fixture *credentialstest.Fixture) string {
	t.Helper()
	var tables []any
	for _, query := range []string{testrows.ReadUsersQuery, testrows.ReadResetTokensQuery, testrows.ReadRefreshTokensQuery} {
		rows, err := fixture.Pool.Query(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		var table [][]any
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				rows.Close()
				t.Fatal(err)
			}
			table = append(table, values)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	data, err := json.Marshal(append(tables, postgresstoretest.ReadOutboxRows(t, fixture.Pool)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantState(t *testing.T, fixture *credentialstest.Fixture, before string) {
	t.Helper()
	if databaseState(t, fixture) != before {
		t.Fatal("credential rows or queued mail changed")
	}
}

type publisher chan outbox.Message

var _ outbox.Publisher = publisher(nil)

func (delivery publisher) Publish(ctx context.Context, message outbox.Message) error {
	select {
	case delivery <- message:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func wantDelivery(t *testing.T, fixture *credentialstest.Fixture, token string) {
	t.Helper()
	delivery := make(publisher, 1)
	relay, err := outbox.NewRelay(outbox.RelayConfig{Store: postgresstore.NewOutboxStore(fixture.Pool), Publisher: delivery, TokenSealKeys: fixture.SealKeys, PollInterval: time.Millisecond, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := deadline(t)
	done := testlocks.Start(t, ctx, func(ctx context.Context) error { return relay.Run(ctx) }).Result
	select {
	case message := <-delivery:
		cancel()
		testlogs.WantError(t, <-done, context.Canceled)
		expiry := fixture.Clock.Now().UTC().Truncate(time.Microsecond).Add(tokenLifetime)
		if message.Kind != outbox.KindPasswordReset || message.Recipient != credentialstest.OwnerEmail || message.Token != token || !message.ExpiresAt.Equal(expiry) {
			t.Fatal("delivery differs from queued reset link")
		}
	case err := <-done:
		t.Fatalf("relay stopped before delivery: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func deadline(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), raceTimeout)
	t.Cleanup(cancel)
	return ctx, cancel
}

func secondService(t *testing.T, fixture *credentialstest.Fixture, before func(context.Context) error) *reset.Service {
	t.Helper()
	other := &credentialstest.Fixture{Store: credentialstest.Wrap(postgresstore.NewCredentialStore(fixture.Pool)), Reset: fixture.Reset}
	other.Reset.Store = other.Store
	other.Pause(before, nil, nil)
	return other.ResetService(t)
}

func noEarlyLog(fixture *credentialstest.Fixture) func(context.Context) error {
	return func(context.Context) error {
		if fixture.Logs.Len() != 0 {
			return errors.New("logged success before transaction returned")
		}
		return nil
	}
}
