package accesstokentests

import (
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/access-token/tests/mocks"
)

func TestShouldRejectInvalidAccessSettings(t *testing.T) {
	t.Parallel()
	const shortKey = mocks.AccessKeyBytes - 1
	for _, tc := range []struct {
		name string
		edit func(*accesstoken.Config)
		want string
	}{
		{"should reject short keys", func(config *accesstoken.Config) { config.Secret = config.Secret[:shortKey] }, "access token secret must contain at least 32 bytes"},
		{requireIssuer, func(config *accesstoken.Config) { config.Issuer = "" }, "access token issuer is required"},
		{requireAudience, func(config *accesstoken.Config) { config.Audience = "" }, "access token audience is required"},
		{"should reject subsecond lifetime", func(config *accesstoken.Config) { config.Lifetime = mocks.ShortLifetime }, "access token lifetime must be at least one second"},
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

func TestShouldIssueSessionClaims(t *testing.T) {
	t.Parallel()
	issuer, secret := issuerWithClearedSecret(t)

	firstToken, firstError := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion, mocks.AccessSessionID)
	secondToken, secondError := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion, mocks.AccessSessionID)

	firstID := wantAccessClaims(t, secret, firstToken, firstError)
	secondID := wantAccessClaims(t, secret, secondToken, secondError)
	if firstID == "" || firstID == secondID {
		t.Error("issued tokens have empty or identical IDs")
	}
}

func TestShouldRejectInvalidSessionOnIssue(t *testing.T) {
	t.Parallel()
	issuer := newIssuer(t, mocks.AccessConfig())

	token, err := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion, uuid.Nil().String())

	if token != "" || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != "invalid access token: "+badSessionID {
		t.Errorf("Issue returned %d bytes and %v", len(token), err)
	}
}

func TestShouldRejectOversizedAccessTokensOnIssue(t *testing.T) {
	t.Parallel()
	const issuerLength = 3000
	config := mocks.AccessConfig()
	config.Issuer = strings.Repeat(".", issuerLength)
	issuer := newIssuer(t, config)

	token, err := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion, mocks.AccessSessionID)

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

	token, err := issuer.Issue(mocks.AccessUserID, mocks.AccessVersion, mocks.AccessSessionID)
	after := time.Now().Unix()

	if err != nil {
		t.Fatal(err)
	}
	wantIssuedBetween(t, config.Secret, token, before, after)
}

func TestShouldAcceptSingleAudience(t *testing.T) {
	t.Parallel()
	issuer, token := tokenWithAudience(t)

	claims, err := issuer.Parse(token)

	wantClaims(t, claims, err, 0)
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
	token := signedAccessToken(t, config.Secret, mocks.AccessClaims())

	beforeExpiry, beforeError := issuer.Parse(token)
	now = mocks.AccessEnd
	atExpiry, expiryError := issuer.Parse(token)
	now += second
	afterExpiry, afterError := issuer.Parse(token)

	wantClaims(t, beforeExpiry, beforeError, mocks.AccessVersion)
	wantRefusal(t, atExpiry, expiryError, "expired")
	wantRefusal(t, afterExpiry, afterError, "expired")
}
