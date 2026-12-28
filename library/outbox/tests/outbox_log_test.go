package outboxtests

import (
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/outbox"
)

func TestShouldRedactNestedMail(t *testing.T) {
	t.Parallel()
	message := outbox.Message{ID: 7, Kind: outbox.KindPasswordReset, Recipient: "recipient-marker", Token: "token-marker"}
	claim := outbox.Claim{Message: message, SealedToken: []byte("sealed-marker")}
	sealKey := []byte("outbox-seal-marker")
	relayConfig := outbox.RelayConfig{TokenSealKeys: [][]byte{sealKey}}

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested Message", Record: message, Markers: []string{message.Recipient, message.Token}},
		{Name: "should redact nested Claim", Record: claim, Markers: []string{message.Recipient, message.Token}, Keys: [][]byte{claim.SealedToken}},
		{Name: "should redact nested RelayConfig", Record: relayConfig, Keys: [][]byte{sealKey}},
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			logs := testlogs.LogNested(t, tc.Record)

			testlogs.WantNestedRedacted(t, logs, tc.Markers, tc.Keys...)
		})
	}
}

func TestShouldKeepNestedMailMetadata(t *testing.T) {
	t.Parallel()
	message := outbox.Message{ID: 7, Kind: outbox.KindPasswordReset, Recipient: "recipient-marker", ExpiresAt: time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)}

	logs := testlogs.LogNested(t, message)

	testlogs.WantLines(t, logs.JSON, testlogs.InOrder, testlogs.Line{
		"level": "INFO", "msg": "nested", "wrapper": testlogs.Line{"Inner": testlogs.Line{
			"ID": 7, "Kind": "password_reset", "ExpiresAt": "2030-01-01T00:00:00Z",
		}},
	})
}
