package accesstokentests

import (
	"strings"
	"testing"
	"time"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/access-token/tests/mocks"
)

func TestShouldRejectInvalidAccessSettings(t *testing.T) {
	t.Parallel()
	const (
		shortKey      = mocks.AccessKeyBytes - 1
		lifetimeError = "access token lifetime must be at least one second"
	)
	for _, tc := range []struct {
		name string
		edit func(*accesstoken.Config)
		want string
	}{
		{"should reject short keys", func(config *accesstoken.Config) { config.Secret = config.Secret[:shortKey] }, "access token secret must contain at least 32 bytes"},
		{requireIssuer, func(config *accesstoken.Config) { config.Issuer = "" }, "access token issuer is required"},
		{requireAudience, func(config *accesstoken.Config) { config.Audience = "" }, "access token audience is required"},
		{"should reject zero lifetime", func(config *accesstoken.Config) { config.Lifetime = 0 }, lifetimeError},
		{"should reject negative lifetime", func(config *accesstoken.Config) { config.Lifetime = -time.Second }, lifetimeError},
		{"should reject subsecond lifetime", func(config *accesstoken.Config) { config.Lifetime = mocks.ShortLifetime }, lifetimeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := mocks.AccessConfig()
			tc.edit(&config)

			issuer, err := accesstoken.NewIssuer(config)

			if issuer != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewIssuer returned %T, %v, want nil and %q", issuer, err, tc.want)
			}
		})
	}
}

func TestShouldIssueJavaAccessClaims(t *testing.T) {
	t.Parallel()
	issuer, secret := issuerWithClearedSecret(t)

	firstToken, firstError := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion)
	secondToken, secondError := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion)

	firstID := wantJavaClaims(t, secret, firstToken, firstError)
	secondID := wantJavaClaims(t, secret, secondToken, secondError)
	if firstID == "" || firstID == secondID {
		t.Error("issued tokens have empty or identical IDs")
	}
}

func TestShouldRejectOversizedAccessTokensOnIssue(t *testing.T) {
	t.Parallel()
	const issuerLength = 3000
	config := mocks.AccessConfig()
	config.Issuer = strings.Repeat(".", issuerLength)
	issuer := newIssuer(t, config)

	token, err := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion)

	if token != "" || err == nil {
		t.Errorf("Issue returned %d bytes, %v, want no token and an error", len(token), err)
	}
}

func TestShouldUseTheSystemClockWhenNowIsNil(t *testing.T) {
	t.Parallel()
	config := mocks.AccessConfig()
	config.Now = nil
	issuer := newIssuer(t, config)
	before := time.Now().Unix()

	token, err := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion)
	after := time.Now().Unix()

	if err != nil {
		t.Fatal(err)
	}
	wantIssuedBetween(t, config.Secret, token, before, after)
}

func TestShouldAcceptJavaAccessTokens(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name              string
		audience          any
		credentialVersion int
	}{
		{"should accept audience array", []string{mocks.AccessAudience}, mocks.AccessVersion},
		{"should accept zero version with string audience", mocks.AccessAudience, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer, token := tokenWithAudience(t, tc.audience, tc.credentialVersion)

			claims, err := issuer.Parse(token)

			wantClaims(t, claims, err, tc.credentialVersion)
		})
	}
}

func TestShouldRequireAccessClaims(t *testing.T) {
	t.Parallel()
	for _, tc := range invalidClaims() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer, token := invalidToken(t, tc.edit)

			claims, err := issuer.Parse(token)

			wantRefusal(t, claims, err, tc.reason)
		})
	}
}

func TestShouldRejectInvalidAccessSignatures(t *testing.T) {
	t.Parallel()
	issuer, cases := invalidSignatures(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			claims, err := issuer.Parse(tc.token)

			wantRefusal(t, claims, err, tc.reason)
		})
	}
}

func TestShouldEnforceAccessExpiry(t *testing.T) {
	t.Parallel()
	const second = 1
	now := int64(mocks.AccessEnd - second)
	config := mocks.AccessConfig()
	config.Now = func() time.Time { return time.Unix(now, 0) }
	issuer := newIssuer(t, config)
	token := signedAccessToken(t, config.Secret, mocks.JavaClaims())

	beforeExpiry, beforeError := issuer.Parse(token)
	now = mocks.AccessEnd
	atExpiry, expiryError := issuer.Parse(token)
	now += second
	afterExpiry, afterError := issuer.Parse(token)

	wantClaims(t, beforeExpiry, beforeError, mocks.AccessVersion)
	wantRefusal(t, atExpiry, expiryError, "expired")
	wantRefusal(t, afterExpiry, afterError, "expired")
}
