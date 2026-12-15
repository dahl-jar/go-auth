package outboxtests

import (
	"context"
	"log/slog"
	"testing"
	"time"

	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	for _, tc := range invalidSettings() {
		t.Run("should reject "+tc.name, func(t *testing.T) {
			config := newConfig(t)
			tc.configure(&config)

			relay, err := outbox.NewRelay(config)

			wantInvalidSettings(t, relay, err, tc.reason)
		})
	}
	duration := time.Millisecond - time.Nanosecond
	for _, tc := range shortDurations(duration) {
		t.Run("should reject "+duration.String()+" "+tc.name, func(t *testing.T) {
			config := newConfig(t)
			tc.configure(&config)

			relay, err := outbox.NewRelay(config)

			wantInvalidSettings(t, relay, err, tc.reason)
		})
	}
}

func TestShouldAcceptBoundarySettings(t *testing.T) {
	t.Run("should accept maximum publish timeout", func(t *testing.T) {
		config := newConfig(t)
		config.PublishTimeout = maxPublishTimeout

		relay, err := outbox.NewRelay(config)

		wantValidSettings(t, relay, err)
	})
	t.Run("should accept minimum settings", func(t *testing.T) {
		config := minimumConfig(t)

		relay, err := outbox.NewRelay(config)

		wantValidSettings(t, relay, err)
	})
}

func TestShouldRejectUninitializedRelay(t *testing.T) {
	for name, relay := range map[string]*outbox.Relay{"nil": nil, "zero value": {}} {
		t.Run("should reject "+name+" relay", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err := relay.Run(ctx)

			if err == nil || err.Error() != "outbox: uninitialized relay" {
				t.Fatal(err)
			}
		})
	}
}

func TestShouldBindTokensToKindAndRecipient(t *testing.T) {
	message := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: mocks.Recipient}

	binding := message.TokenBinding()

	if binding != "email_verification\nuser@example.com" {
		t.Fatal("wrong verification binding")
	}
}

func TestShouldRedactMail(t *testing.T) {
	fixture := newFixture(t)
	message, claim := fixture.mail()

	fixture.config.Logger.InfoContext(t.Context(), "mail", slog.Any("message", message), slog.Any("claim", claim))

	fixture.wantRedactedMail(t, message, claim)
}

func TestShouldRedactRelayConfig(t *testing.T) {
	fixture := newFixture(t)
	fixture.config.TokenSealKeys = append(fixture.config.TokenSealKeys, testsetup.RandomKey(t, opaquetoken.SealKeyBytes))

	fixture.config.Logger.InfoContext(t.Context(), "settings", slog.Any("config", fixture.config))

	fixture.wantRedactedConfig(t)
}
