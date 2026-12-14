package sessiontests

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

func TestShouldRejectInvalidSessionConfig(t *testing.T) {
	fixture := newFixture(t)
	t.Run("should accept a one second remembered lifetime", func(t *testing.T) {
		config := fixture.config
		config.RememberedLifetime = time.Second

		_, err := session.NewService(config)

		must(t, err)
	})
	const tooBrief = time.Second - time.Nanosecond
	for _, tc := range []struct {
		name   string
		change func(*session.Config)
		want   string
	}{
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
	fixture.wantEvent(t, info, loginMessage, "", fixture.userID)
}

func TestShouldIssueVerifiedSessions(t *testing.T) {
	const short = 2 * time.Hour
	const long = 3 * day
	for _, tc := range []struct {
		name                            string
		persistent                      bool
		sessionLife, rememberLife, want time.Duration
	}{
		{"should default ordinary", ordinary, 0, 0, day},
		{"should default remembered", remember, 0, 0, month},
		{"should override ordinary", ordinary, short, long, short},
		{"should override remembered", remember, short, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := sessionLifetimeFixture(t, tc.sessionLife, tc.rememberLife, tc.persistent)
			starts := fixture.probeHashes(t)

			grant, err := fixture.service.Login(t.Context(), fixture.input)

			fixture.wantGrant(t, grant, err)
			wantHashStarts(t, *starts, 1)
			fixture.wantSession(t, grant, tc.want)
		})
	}
}

func TestShouldHideUnknownUsers(t *testing.T) {
	fixture := verifiedFixture(t)
	_, unverified, deleted := fixture.seedInactiveUsers(t)
	for _, tc := range []struct{ name, identifier, plaintext string }{
		{"unknown user", rand.Text(), fixture.input.Password},
		{"null byte", fixture.user.Username + "\x00", fixture.input.Password},
		{"invalid encoding", fixture.user.Username + "\xff", fixture.input.Password},
		{"deleted user", deleted, fixture.input.Password},
		{"wrong password", fixture.user.Username, rand.Text()},
		{"wrong unverified password", unverified, rand.Text()},
	} {
		t.Run("should hide "+tc.name, func(t *testing.T) {
			input := session.LoginInput{Identifier: tc.identifier, Password: tc.plaintext}

			grant, err := fixture.service.Login(t.Context(), input)

			fixture.wantDeniedLogin(t, grant, err, session.ErrInvalidCredentials)
		})
	}
}

func TestShouldCompareAbsentPasswords(t *testing.T) {
	fixture := newFixture(t)
	fixture.seed(t, mocks.Deleted, fixture.config.Passwords, rand.Text())
	var calls int
	config := fastConfig()
	config.OnHashStart = func() { calls++ }
	fixture.config.Passwords = newHasher(t, config)
	fixture.build(t)
	for name, identifier := range map[string]string{"unknown": rand.Text(), "deleted": fixture.user.Username} {
		t.Run("should compare "+name+" password", func(t *testing.T) {
			calls = 0
			input := session.LoginInput{Identifier: identifier, Password: fixture.input.Password}

			grant, err := fixture.service.Login(t.Context(), input)

			fixture.wantDeniedLogin(t, grant, err, session.ErrInvalidCredentials)
			wantHashStarts(t, calls, 1)
		})
	}
}

func TestShouldReportCorruptHashes(t *testing.T) {
	fixture := verifiedFixture(t)
	fixture.exec(t, mocks.Corrupt, rand.Text(), fixture.userID)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantDeniedLogin(t, grant, err, password.ErrHashMalformed)
}

func TestShouldRequireVerifiedEmail(t *testing.T) {
	fixture := legacyFixture(t, mocks.Unverified)
	fixture.upgrade(t)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantDeniedLogin(t, grant, err, session.ErrEmailNotVerified)
	fixture.wantOriginalHash(t)
}

func TestShouldUpgradeBcryptAtLogin(t *testing.T) {
	const verifyAndUpgrade = 2
	fixture := legacyFixture(t, mocks.Bcrypt)
	starts := fixture.probeHashes(t)

	grant, err := fixture.service.Login(t.Context(), fixture.input)

	fixture.wantGrant(t, grant, err)
	wantHashStarts(t, *starts, verifyAndUpgrade)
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
		{"should reject a changed password", mocks.Replace, credentialsChanged, session.ErrInvalidCredentials},
		{"should reject a deleted user", mocks.SoftDelete, credentialsChanged, session.ErrInvalidCredentials},
		{"should require email verification again", mocks.Unverify, "email not verified", session.ErrEmailNotVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := legacyFixture(t, mocks.Bcrypt)
			expected, updated := fixture.changeCredentialsDuringLogin(t, tc.query)

			grant, err := fixture.service.Login(t.Context(), fixture.input)

			fixture.wantDeniedLogin(t, grant, err, tc.want)
			fixture.wantEvent(t, warn, loginWarning, tc.reason, fixture.userID, fixture.input.Identifier, fixture.input.Password, fixture.user.PasswordHash)
			if !*updated || fixture.storedPasswordHash(t) != expected {
				t.Error("login overwrote the concurrent update")
			}
		})
	}
}
