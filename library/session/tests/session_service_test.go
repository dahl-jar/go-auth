package sessiontests

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldRejectInvalidSessionConfig(t *testing.T) {
	fixture := newFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*session.Config)
	}{
		{"should accept thirty days", func(config *session.Config) {
			config.SessionLifetime, config.RememberedLifetime, config.IdleLimit = month, month, month
		}},
		{"should accept an idle limit above the access lifetime", func(config *session.Config) { config.IdleLimit = time.Hour + time.Nanosecond }},
		{"should accept a one second remembered lifetime", func(config *session.Config) { config.RememberedLifetime = time.Second }},
		{"should accept a one second session lifetime", func(config *session.Config) { config.SessionLifetime = time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := fixture.config
			tc.change(&config)

			_, err := session.NewService(config)

			testlogs.Must(t, err)
		})
	}
	const tooBrief = time.Second - time.Nanosecond
	for _, tc := range []struct {
		name   string
		change func(*session.Config)
		want   string
	}{
		{"should reject excessive remembered lifetime", func(config *session.Config) { config.RememberedLifetime = month + time.Nanosecond }, "session: remembered lifetime exceeds 30 days"},
		{"should reject excessive session lifetime", func(config *session.Config) { config.SessionLifetime = month + time.Nanosecond }, "session: session lifetime exceeds 30 days"},
		{"should reject negative idle limit", func(config *session.Config) { config.IdleLimit = -time.Second }, "session: negative idle limit"},
		{"should reject short idle limit", func(config *session.Config) { config.IdleLimit = tooBrief }, "session: idle limit requires at least one second"},
		{"should reject excessive idle limit", func(config *session.Config) { config.IdleLimit = month + time.Nanosecond }, "session: idle limit exceeds 30 days"},
		{"should reject equal access lifetime", func(config *session.Config) { config.IdleLimit = time.Hour }, "session: access token lifetime must be shorter than idle limit"},
		{"should reject longer access lifetime", func(config *session.Config) { config.IdleLimit = time.Second }, "session: access token lifetime must be shorter than idle limit"},
		{"should require store", func(config *session.Config) { config.Store = nil }, "session: missing session store"},
		{"should require hasher", func(config *session.Config) { config.Passwords = nil }, "session: missing password hasher"},
		{"should require issuer", func(config *session.Config) { config.AccessTokens = nil }, "session: missing access tokens"},
		{"should reject short key", func(config *session.Config) { config.TokenHashKey = config.TokenHashKey[:keySize-1] }, "session: token hash key requires 32 bytes or more"},
		{"should reject negative remembered lifetime", func(config *session.Config) { config.RememberedLifetime = -time.Second }, "session: negative remembered lifetime"},
		{"should reject negative lifetime", func(config *session.Config) { config.SessionLifetime = -time.Second }, "session: negative session lifetime"},
		{"should reject short session lifetime", func(config *session.Config) { config.SessionLifetime = tooBrief }, "session: session lifetime requires at least one second"},
		{"should reject short remembered lifetime", func(config *session.Config) { config.RememberedLifetime = tooBrief }, "session: remembered lifetime requires at least one second"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := fixture.config
			tc.change(&config)

			service, err := session.NewService(config)

			if service != nil || err == nil || err.Error() != tc.want {
				t.Errorf("configuration error: %v", err)
			}
		})
	}
}

func TestShouldUseDefaults(t *testing.T) {
	fixture := defaultFixture(t)
	before := time.Now()

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	after := time.Now()
	fixture.wantGrant(t, grant, err)
	if grant.RefreshExpiresAt.Before(before.Add(day)) || grant.RefreshExpiresAt.After(after.Add(day)) {
		t.Errorf("refresh deadline = %v, want between %v and %v", grant.RefreshExpiresAt, before.Add(day), after.Add(day))
	}
	fixture.wantEvent(t, "INFO", "logged in", "", fixture.userID, fixture.secrets(t, grant)...)
}

func TestShouldIssueVerifiedSessions(t *testing.T) {
	const short = 2 * time.Hour
	const long = 3 * day
	for _, tc := range []struct {
		name                            string
		persistent                      bool
		sessionLife, rememberLife, want time.Duration
	}{
		{"should default remembered", remember, 0, 0, week},
		{"should override ordinary", ordinary, short, long, short},
		{"should override remembered", remember, short, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := sessionLifetimeFixture(t, tc.sessionLife, tc.rememberLife, tc.persistent)
			starts := fixture.probeHashes(t)

			grant, err := fixture.service.Login(t.Context(), fixture.input)

			fixture.wantGrant(t, grant, err)
			testlogs.WantHashStarts(t, *starts, 1)
			fixture.wantSession(t, grant, tc.want)
		})
	}
}

func TestShouldHideUnknownUsers(t *testing.T) {
	fixture := verifiedFixture(t)
	unverified := fixture.seedUnverifiedUser(t)
	for _, tc := range []struct{ name, identifier, plaintext, reason string }{
		{"null byte", fixture.user.Username + "\x00", fixture.input.Password, ""},
		{"invalid encoding", fixture.user.Username + "\xff", fixture.input.Password, ""},
		{"wrong password", fixture.user.Username, rand.Text(), "wrong password"},
		{"wrong unverified password", unverified, rand.Text(), ""},
	} {
		t.Run("should hide "+tc.name, func(t *testing.T) {
			fixture.logs.Reset()
			input := session.LoginInput{Identifier: tc.identifier, Password: tc.plaintext}

			grant, err := fixture.service.Login(t.Context(), input)

			fixture.wantDeniedLogin(t, grant, err, session.ErrInvalidCredentials)
			if tc.reason != "" {
				fixture.wantEvent(t, "WARN", loginWarning, tc.reason, fixture.userID, tc.identifier, tc.plaintext, fixture.user.PasswordHash)
			}
		})
	}
}

func TestShouldCompareAbsentPasswords(t *testing.T) {
	fixture := newFixture(t)
	var calls int64
	config := testsetup.FastPasswordConfig()
	config.OnHashStart = func() { calls++ }
	fixture.config.Passwords = testsetup.NewPasswordHasher(t, config)
	fixture.build(t)
	calls = 0
	input := session.LoginInput{Identifier: rand.Text(), Password: rand.Text()}

	grant, err := fixture.service.Login(t.Context(), input)

	fixture.wantDeniedLogin(t, grant, err, session.ErrInvalidCredentials)
	testlogs.WantHashStarts(t, calls, 1)
	fixture.wantEvent(t, "WARN", loginWarning, "user not found", 0, input.Identifier, input.Password)
}

func TestShouldReportCorruptHashes(t *testing.T) {
	fixture := verifiedFixture(t)
	fixture.exec(t, testrows.UpdateUserPasswordHashQuery, fixture.userID, rand.Text())

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantDeniedLogin(t, grant, err, password.ErrHashMalformed)
}

func TestShouldRequireVerifiedEmail(t *testing.T) {
	fixture := legacyFixture(t, testsetup.UnverifiedUser)
	fixture.upgrade(t)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantDeniedLogin(t, grant, err, session.ErrEmailNotVerified)
	fixture.wantOriginalHash(t)
	fixture.wantEvent(t, "WARN", loginWarning, "email not verified", fixture.userID, fixture.input.Identifier, fixture.input.Password, fixture.user.PasswordHash)
}

func TestShouldUpgradeBcryptAtLogin(t *testing.T) {
	const verifyAndUpgrade = 2
	fixture := legacyFixture(t, mocks.Bcrypt)
	starts := fixture.probeHashes(t)

	grant := fixture.startSession(t, ordinary)

	testlogs.WantHashStarts(t, *starts, verifyAndUpgrade)
	fixture.wantClaims(t, grant, fixture.user.CredentialVersion)
	if !strings.HasPrefix(fixture.wantMatchingPassword(t), "$argon2id$") {
		t.Error("expected Argon2id upgrade")
	}
}

func TestShouldKeepBcryptWhenUpgradeDisabled(t *testing.T) {
	fixture := legacyFixture(t, mocks.Bcrypt)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantGrant(t, grant, err)
	fixture.wantClaims(t, grant, fixture.user.CredentialVersion)
	hash := fixture.wantMatchingPassword(t)
	if strings.HasPrefix(hash, "$argon2id$") || hash != fixture.user.PasswordHash {
		t.Error("unexpected hash upgrade")
	}
}

func TestShouldAbortOnUpgradeFailure(t *testing.T) {
	fixture := legacyFixture(t, mocks.Bcrypt)
	fixture.upgrade(t)
	fixture.exec(t, mocks.BcryptOnly)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	wantViolation(t, grant, err, "bcrypt_only")
	fixture.wantRows(t, 0)
	fixture.wantOriginalHash(t)
}

func TestShouldDiscardUncommittedSessions(t *testing.T) {
	for _, tc := range []constraint{insertFailure, commitFailure} {
		t.Run(tc.title, func(t *testing.T) {
			fixture := legacyFixture(t, mocks.Bcrypt)
			original := fixture.startSession(t, ordinary)
			fixture.upgrade(t)
			fixture.exec(t, tc.query)
			fixture.logs.Reset()

			grant, err := fixture.service.Login(t.Context(), fixture.input)

			wantViolation(t, grant, err, tc.name)
			fixture.wantSilent(t)
			fixture.wantOriginalSession(t, original)
			fixture.wantOriginalHash(t)
		})
	}
}

func TestShouldRejectChangedCredentials(t *testing.T) {
	const credentialsChanged = "credentials changed"
	for _, tc := range []struct {
		name, query, reason string
		want                error
	}{
		{"should reject a changed password", testrows.UpdateUserPasswordHashQuery, credentialsChanged, session.ErrInvalidCredentials},
		{"should reject a deleted user", mocks.SoftDelete, credentialsChanged, session.ErrInvalidCredentials},
		{"should require email verification again", mocks.Unverify, "email not verified", session.ErrEmailNotVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := legacyFixture(t, mocks.Bcrypt)
			expected, updated := fixture.changeCredentialsDuringLogin(t, tc.query)

			grant, err := fixture.service.Login(t.Context(), fixture.input)

			fixture.wantDeniedLogin(t, grant, err, tc.want)
			fixture.wantEvent(t, "WARN", loginWarning, tc.reason, fixture.userID, fixture.input.Identifier, fixture.input.Password, fixture.user.PasswordHash)
			if !*updated || fixture.storedPasswordHash(t) != expected {
				t.Error("login overwrote the concurrent update")
			}
		})
	}
}

func TestShouldIssueOpaqueRefreshTokens(t *testing.T) {
	const decodedLength = 32
	fixture := verifiedFixture(t)
	first := fixture.startSession(t, ordinary)

	second := fixture.startSession(t, ordinary)

	if first.RefreshToken == second.RefreshToken {
		t.Error("repeated refresh token")
	}
	for _, token := range []string{first.RefreshToken, second.RefreshToken} {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(decoded) != decodedLength || len(token) != base64.RawURLEncoding.EncodedLen(decodedLength) {
			t.Errorf("refresh token: got %d characters, want strict unpadded base64url for %d bytes", len(token), decodedLength)
		}
	}
}
