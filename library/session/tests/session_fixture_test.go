package sessiontests

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

const (
	day      = 24 * time.Hour
	week     = 7 * day
	month    = 30 * day
	ordinary = false
	remember = true
)

const keySize = 32

type sessionFixture struct {
	pool    *pgxpool.Pool
	config  session.Config
	service *session.Service
	clock   *testsetup.Clock
	logs    bytes.Buffer
	user    postgresstoretest.User
	userID  int64
	input   session.LoginInput
}

type row testrows.RefreshTokenRow

const (
	loginWarning   = "refused login"
	refreshWarning = "refused refresh"
)

func newFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := &sessionFixture{
		pool:  postgresstoretest.NewPool(t),
		clock: testsetup.NewClock(time.Unix(1800000000, 0).UTC()),
	}
	fixture.config = testsetup.NewSessionConfig(t, fixture.pool, fixture.clock.Now)
	fixture.config.Logger = testlogs.NewJSONLogger(&fixture.logs, slog.LevelInfo)
	fixture.build(t)
	return fixture
}

func (fixture *sessionFixture) build(t *testing.T) {
	t.Helper()
	fixture.service = testsetup.NewSessionService(t, fixture.config)
}

type mock func(string) postgresstoretest.User

func (fixture *sessionFixture) seed(t *testing.T, makeUser mock, hasher *password.Hasher, plaintext string) {
	t.Helper()
	seeded := testsetup.SeedHashedUser(t, fixture.pool, hasher, plaintext, makeUser)
	fixture.user = seeded.User
	fixture.userID = seeded.ID
	fixture.input = seeded.Input
}

func verifiedFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := newFixture(t)
	fixture.seed(t, testsetup.VerifiedUser, fixture.config.Passwords, " "+rand.Text()+" ")
	return fixture
}

func legacyFixture(t *testing.T, makeUser mock) *sessionFixture {
	t.Helper()
	fixture := newFixture(t)
	config := testsetup.FastPasswordConfig()
	config.WriteBcrypt = true
	fixture.seed(t, makeUser, testsetup.NewPasswordHasher(t, config), rand.Text())
	return fixture
}

func (fixture *sessionFixture) upgrade(t *testing.T) {
	t.Helper()
	config := testsetup.FastPasswordConfig()
	config.UpgradeBcrypt = true
	fixture.config.Passwords = testsetup.NewPasswordHasher(t, config)
	fixture.build(t)
}

func (fixture *sessionFixture) startSession(t *testing.T, persistent bool) session.Grant {
	t.Helper()
	input := fixture.input
	input.Remember = persistent
	grant, err := fixture.service.Login(t.Context(), input)
	fixture.wantGrant(t, grant, err)
	return grant
}

func (fixture *sessionFixture) rotateSession(t *testing.T, grant session.Grant) session.Grant {
	t.Helper()
	rotated, err := fixture.service.Refresh(t.Context(), grant.RefreshToken)
	testlogs.Must(t, err)
	return rotated
}

func (fixture *sessionFixture) exec(t *testing.T, query string, arguments ...any) {
	t.Helper()
	_, err := fixture.pool.Exec(t.Context(), query, arguments...)
	testlogs.Must(t, err)
}

func (fixture *sessionFixture) wantRows(t *testing.T, count int) []row {
	t.Helper()
	rows := testrows.ReadRefreshTokens(t, t.Context(), fixture.pool)
	if len(rows) != count {
		t.Fatalf("got %d rows, want %d", len(rows), count)
	}
	records := make([]row, len(rows))
	for i, record := range rows {
		records[i] = row(record)
	}
	return records
}

func (fixture *sessionFixture) storedPasswordHash(t *testing.T) string {
	t.Helper()
	hash, credentialVersion := testrows.ReadUserPassword(t, t.Context(), fixture.pool, fixture.userID)
	if credentialVersion != fixture.user.CredentialVersion {
		t.Errorf("credential version changed to %d", credentialVersion)
	}
	return hash
}

func (fixture *sessionFixture) wantClaims(t *testing.T, grant session.Grant, credentialVersion int) {
	t.Helper()
	claims, err := fixture.config.AccessTokens.Parse(grant.AccessToken)
	testlogs.Must(t, err)
	if claims.UserID != fixture.userID || claims.CredentialVersion != credentialVersion {
		t.Errorf("unexpected claims %+v", claims)
	}
}

func wantRefusal(t *testing.T, grant session.Grant, err, want error) {
	t.Helper()
	if grant != (session.Grant{}) || !errors.Is(err, want) {
		t.Errorf("expected empty grant and %v, got error %v", want, err)
	}
}

func (fixture *sessionFixture) wantEvent(t *testing.T, level, message, reason string, userID int64, secrets ...string) {
	t.Helper()
	defer fixture.logs.Reset()
	line := testlogs.Line{
		slog.LevelKey:   level,
		slog.MessageKey: message,
	}
	if reason != "" {
		line["reason"] = reason
	}
	if userID != 0 {
		line["user_id"] = userID
	}
	testlogs.WantLines(t, fixture.logs.Bytes(), testlogs.InOrder, line)
	testlogs.WantNoSecrets(t, fixture.logs.Bytes(), nil, secrets...)
}

func (fixture *sessionFixture) wantSilent(t *testing.T) {
	t.Helper()
	testlogs.WantLines(t, fixture.logs.Bytes(), testlogs.InOrder)
}

func (record row) active() bool { return record.RevokedAt == nil && record.ReplacedBy == nil }

func (record row) revokedAt(timestamp time.Time) bool {
	return record.RevokedAt != nil && record.RevokedAt.Equal(timestamp)
}

func (record row) pointsTo(next row) bool {
	return record.ReplacedBy != nil && *record.ReplacedBy == next.ID
}

func (record row) matches(t *testing.T, grant session.Grant, issued, expires time.Time, persistent bool, secretKey []byte) bool {
	t.Helper()
	return record.UserID == grant.UserID && record.TokenHash == testrows.TokenDigest(t, secretKey, grant.RefreshToken) && record.IssuedAt.Equal(issued) && record.ExpiresAt.Equal(expires) && grant.RefreshExpiresAt.Equal(expires) && grant.Persistent == persistent && record.Persistent == persistent
}

type constraint struct{ title, name, query string }

var (
	insertFailure = constraint{"should roll back on insert failure", "must_persist", mocks.RequirePersistent}
	commitFailure = constraint{"should roll back on commit failure", "one_session", testlocks.RequireOneSession}
)

func wantViolation(t *testing.T, grant session.Grant, err error, name string) {
	t.Helper()
	if grant != (session.Grant{}) || !testlocks.HasConstraint(err, name) {
		t.Fatalf("expected empty grant and %s, got %v", name, err)
	}
}

func (fixture *sessionFixture) other(t *testing.T) session.Grant {
	t.Helper()
	user := mocks.Bcrypt(fixture.user.PasswordHash)
	userID := postgresstoretest.InsertUser(t, fixture.pool, user)
	grant, err := fixture.service.Login(t.Context(), session.LoginInput{Identifier: user.Username, Password: fixture.input.Password, Remember: true})
	testlogs.Must(t, err)
	if grant.UserID != userID {
		t.Fatal("wrong second owner")
	}
	return grant
}

func (fixture *sessionFixture) observe(t *testing.T, hook func()) {
	t.Helper()
	config := testsetup.FastPasswordConfig()
	config.UpgradeBcrypt = true
	var ready bool
	config.OnHashStart = func() {
		if ready {
			hook()
		}
	}
	fixture.config.Passwords = testsetup.NewPasswordHasher(t, config)
	fixture.build(t)
	ready = true
}

func (fixture *sessionFixture) wantGrant(t *testing.T, grant session.Grant, err error) {
	t.Helper()
	testlogs.Must(t, err)
	if grant.UserID != fixture.userID || grant.RefreshToken == "" || grant.AccessToken == "" {
		t.Fatal("incomplete grant")
	}
}

func (fixture *sessionFixture) wantDeniedLogin(t *testing.T, grant session.Grant, err, expected error) {
	t.Helper()
	wantRefusal(t, grant, err, expected)
	fixture.wantRows(t, 0)
}

func defaultFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := verifiedFixture(t)
	testlogs.SetDefaultLogger(t, fixture.config.Logger)
	fixture.config.Now = nil
	fixture.config.Logger = nil
	fixture.build(t)
	return fixture
}

func (fixture *sessionFixture) probeHashes(t *testing.T) *int64 {
	t.Helper()
	var calls int64
	fixture.observe(t, func() {
		calls++
		testlogs.Must(t, testlocks.Probe(t.Context(), fixture.pool, testlocks.ProbeUserLock, fixture.userID))
	})
	return &calls
}

func (fixture *sessionFixture) wantSession(t *testing.T, grant session.Grant, lifetime time.Duration) {
	t.Helper()
	fixture.wantClaims(t, grant, fixture.user.CredentialVersion)
	record := fixture.wantRows(t, 1)[0]
	now := fixture.clock.Now()
	issued, expires := now.Truncate(time.Microsecond), now.Add(lifetime).Truncate(time.Microsecond)
	if !record.active() || !record.matches(t, grant, issued, expires, fixture.input.Remember, fixture.config.TokenHashKey) {
		t.Error("incorrect session fields")
	}
}

func (fixture *sessionFixture) wantMatchingPassword(t *testing.T) string {
	t.Helper()
	hash := fixture.storedPasswordHash(t)
	match, err := fixture.config.Passwords.Verify(t.Context(), fixture.input.Password, hash)
	testlogs.Must(t, err)
	if !match.Matches {
		t.Error("stored hash does not match")
	}
	return hash
}

func (fixture *sessionFixture) wantOriginalHash(t *testing.T) {
	t.Helper()
	if fixture.storedPasswordHash(t) != fixture.user.PasswordHash {
		t.Error("changed password hash")
	}
}

func (fixture *sessionFixture) wantOriginalSession(t *testing.T, original session.Grant) {
	t.Helper()
	record := fixture.wantRows(t, 1)[0]
	if !record.active() || record.TokenHash != testrows.TokenDigest(t, fixture.config.TokenHashKey, original.RefreshToken) {
		t.Error("changed original session")
	}
}

func (fixture *sessionFixture) changeCredentialsDuringLogin(t *testing.T, query string) (string, *bool) {
	t.Helper()
	const timeout = 2 * time.Second
	expected := fixture.user.PasswordHash
	arguments := []any{fixture.userID}
	if query == testrows.UpdateUserPasswordHashQuery {
		expected = rand.Text()
		arguments = append(arguments, expected)
	}
	var updated bool
	fixture.observe(t, func() {
		if updated {
			return
		}
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		_, err := fixture.pool.Exec(ctx, query, arguments...)
		testlogs.Must(t, err)
		updated = true
	})
	return expected, &updated
}

func (fixture *sessionFixture) seedUnverifiedUser(t *testing.T) string {
	t.Helper()
	unverified := testsetup.UnverifiedUser(fixture.user.PasswordHash)
	postgresstoretest.InsertUser(t, fixture.pool, unverified)
	return unverified.Username
}

func sessionLifetimeFixture(t *testing.T, sessionLifetime, rememberedLifetime time.Duration, persistent bool) *sessionFixture {
	t.Helper()
	fixture := verifiedFixture(t)
	fixture.clock.Advance(time.Microsecond - time.Nanosecond)
	fixture.config.SessionLifetime = sessionLifetime
	fixture.config.RememberedLifetime = rememberedLifetime
	fixture.input.Remember = persistent
	if persistent {
		fixture.input.Identifier = fixture.user.Email
	}
	fixture.input.Identifier = " " + strings.ToUpper(fixture.input.Identifier) + " "
	return fixture
}
