package outboxtests

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"testing"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/outbox/tests/mocks"
)

const maxPublishTimeout = time.Duration(math.MaxInt64) - 2*storeLimit

func newConfig(t *testing.T) outbox.RelayConfig {
	t.Helper()
	return outbox.RelayConfig{TokenSealKeys: [][]byte{sealKey(t)}, Store: &mocks.Store{}, Publisher: &mocks.Publisher{}}
}

type invalidSetting struct {
	name, reason string
	configure    func(*outbox.RelayConfig)
}

func invalidSettings(t *testing.T) []invalidSetting {
	t.Helper()
	shortKey := sealKey(t)[:opaquetoken.SealKeyBytes-1]
	return []invalidSetting{
		{"missing store", "outbox: store is required", func(config *outbox.RelayConfig) { config.Store = nil }},
		{"missing publisher", "outbox: publisher is required", func(config *outbox.RelayConfig) { config.Publisher = nil }},
		{"empty keys", "opaquetoken: seal key list is empty", func(config *outbox.RelayConfig) { config.TokenSealKeys = nil }},
		{"short previous key", "opaquetoken: seal key requires exactly 32 bytes", func(config *outbox.RelayConfig) { config.TokenSealKeys = append(config.TokenSealKeys, shortKey) }},
		{"excessive timeout", "outbox: publish timeout must be at most 2562047h47m6.854775807s", func(config *outbox.RelayConfig) { config.PublishTimeout = maxPublishTimeout + 1 }},
		{"inverted retry bounds", "outbox: maximum retry must equal or exceed initial retry", func(config *outbox.RelayConfig) {
			config.InitialRetry = 2 * time.Millisecond
			config.MaxRetry = time.Millisecond
		}},
		{"negative pause threshold", "outbox: pause after must be at least 1", func(config *outbox.RelayConfig) { config.PauseAfter = -1 }},
	}
}

func shortDurations(duration time.Duration) []invalidSetting {
	return []invalidSetting{
		{"poll interval", "outbox: poll interval must be at least 1ms", func(config *outbox.RelayConfig) { config.PollInterval = duration }},
		{"initial retry", "outbox: initial retry must be at least 1ms", func(config *outbox.RelayConfig) { config.InitialRetry = duration }},
		{"maximum retry", "outbox: maximum retry must be at least 1ms", func(config *outbox.RelayConfig) { config.MaxRetry = duration }},
		{"publish timeout", "outbox: publish timeout must be at least 1ms", func(config *outbox.RelayConfig) { config.PublishTimeout = duration }},
	}
}

func minimumConfig(t *testing.T) outbox.RelayConfig {
	t.Helper()
	config := newConfig(t)
	config.PauseAfter = 1
	config.InitialRetry = time.Millisecond
	config.MaxRetry = time.Millisecond
	config.PollInterval = time.Millisecond
	config.PublishTimeout = time.Millisecond
	return config
}

func wantInvalidSettings(t *testing.T, relay *outbox.Relay, err error, reason string) {
	t.Helper()
	if relay != nil || err == nil || err.Error() != reason {
		t.Fatalf("want %s, got %v", reason, err)
	}
}

func wantValidSettings(t *testing.T, relay *outbox.Relay, err error) {
	t.Helper()
	if err != nil || relay == nil {
		t.Fatal("valid settings refused", err)
	}
}

func (fixture *relayFixture) mail() (outbox.Message, outbox.Claim) {
	messageRow := mocks.Verification(fixture.now, fixture.sealer)
	messageRow.ID = 1
	message := newMessage(messageRow)
	claim := outbox.Claim{Message: message, SealedToken: messageRow.SealedToken, Attempt: 1, Remaining: time.Hour}
	claim.Message.Token = ""
	return message, claim
}

func (fixture *relayFixture) wantRedactedMail(t *testing.T, message outbox.Message, claim outbox.Claim) {
	t.Helper()
	wantPrivate(t, fixture.logs.Bytes(), claim.SealedToken)
	fields := func() line {
		return line{messageIDKey: float64(1), kindKey: message.Kind, "expires_at": message.ExpiresAt.Format(time.RFC3339Nano)}
	}
	claimFields := fields()
	claimFields[attemptKey] = float64(1)
	fixture.wantLogs(t, line{levelKey: successLevel, textKey: "mail", "message": fields(), "claim": claimFields})
}

func (fixture *relayFixture) wantRedactedConfig(t *testing.T) {
	t.Helper()
	for _, key := range fixture.config.TokenSealKeys {
		wantPrivate(t, fixture.logs.Bytes(), key)
	}
	fixture.wantLogs(t, line{levelKey: successLevel, textKey: "settings", "config": "[redacted]"})
}

func wantPrivate(t *testing.T, data, secret []byte) {
	t.Helper()
	if bytes.Contains(data, secret) {
		t.Fatal("raw secret in log")
	}
	for _, encoded := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret)} {
		if bytes.Contains(data, []byte(encoded)) {
			t.Fatal("encoded secret in log")
		}
	}
}
