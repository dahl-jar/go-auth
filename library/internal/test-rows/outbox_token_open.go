package testrows

import (
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

func OpenOutboxToken(tb testing.TB, sealer *opaquetoken.Sealer, row postgresstoretest.OutboxRow) string {
	tb.Helper()
	if len(row.SealedToken) == 0 {
		tb.Fatal("missing sealed token")
	}
	message := outbox.Message{Kind: row.Kind, Recipient: row.Recipient}
	token, err := sealer.Open(row.SealedToken, message.TokenBinding())
	if err != nil {
		tb.Fatal(err)
	}
	return token
}
