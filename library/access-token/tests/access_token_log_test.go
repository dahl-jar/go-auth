package accesstokentests

import (
	"testing"
	"time"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

func TestShouldRedactNestedKeys(t *testing.T) {
	t.Parallel()
	config := accesstoken.Config{Secret: []byte("config-marker")}
	secret := []byte("issuer-marker-01234567890123456789")
	issuer := newIssuer(t, accesstoken.Config{Secret: secret, Issuer: "issuer", Audience: "audience", Lifetime: time.Minute})

	cases := []testlogs.NestedRecord{
		{Name: "should redact nested Config", Record: config, Keys: [][]byte{config.Secret}},
		{Name: "should redact nested Issuer", Record: *issuer, Keys: [][]byte{secret}},
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			logs := testlogs.LogNested(t, tc.Record)

			testlogs.WantNestedRedacted(t, logs, tc.Markers, tc.Keys...)
		})
	}
}

func TestShouldHidePrivateIssuerKey(t *testing.T) {
	t.Parallel()
	secret := []byte("issuer-marker-01234567890123456789")
	issuer := newIssuer(t, accesstoken.Config{Secret: secret, Issuer: "issuer", Audience: "audience", Lifetime: time.Minute})

	printed := testlogs.PrintPrivate(*issuer)

	testlogs.WantNoKeySecrets(t, printed, nil, secret)
}
