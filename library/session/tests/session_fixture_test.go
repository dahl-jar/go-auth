package sessiontests

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
	"github.com/dahl-jar/go-auth/library/session/tests/mocks"
)

const (
	day      = 24 * time.Hour
	month    = 30 * day
	ordinary = false
	remember = true
)

const (
	keySize    = 32
	memory     = 64
	iterations = 1
	lanes      = 1
	workers    = 2
)

const (
	info    = "INFO"
	warn    = "WARN"
	changed = ": credential version mismatch"
)

type sessionFixture struct {
	pool    *pgxpool.Pool
	config  session.Config
	service *session.Service
	now     time.Time
	logs    bytes.Buffer
	user    postgresstoretest.User
	userID  int64
	input   session.LoginInput
}

type row struct {
	tokenID, owner  int64
	hash            string
	issued, expires time.Time
	persistent      bool
	revoked         *time.Time
	link            *int64
}

const (
	loginMessage   = "logged in"
	logoutMessage  = "logged out"
	loginWarning   = "refused login"
	refreshWarning = "refused refresh"
)

type event struct {
	Message string `json:"msg"`
	Level   string `json:"level"`
	Reason  string `json:"reason"`
	ID      *int64 `json:"user_id"`
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fastConfig() password.Config {
	return password.Config{Argon2MemoryKiB: memory, Argon2Time: iterations, Argon2Threads: lanes}
}

func newHasher(t *testing.T, config password.Config) *password.Hasher {
	t.Helper()
	hasher, err := password.NewHasher(config)
	must(t, err)
	return hasher
}

func newSecretKey(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, keySize)
	_, err := rand.Read(secret)
	must(t, err)
	return secret
}

func newFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := &sessionFixture{pool: postgresstoretest.NewPool(t), now: time.Unix(1800000000, 0).UTC()}
	now := func() time.Time { return fixture.now }
	issuer, err := accesstoken.NewIssuer(accesstoken.Config{Secret: newSecretKey(t), Issuer: rand.Text(), Audience: rand.Text(), Lifetime: time.Hour, Now: now})
	must(t, err)
	fixture.config = session.Config{Store: postgresstore.New(fixture.pool), Passwords: newHasher(t, fastConfig()), AccessTokens: issuer, TokenHashKey: newSecretKey(t), Now: now, Logger: slog.New(slog.NewJSONHandler(&fixture.logs, nil))}
	fixture.build(t)
	return fixture
}

func (fixture *sessionFixture) build(t *testing.T) {
	t.Helper()
	service, err := session.NewService(fixture.config)
	must(t, err)
	fixture.service = service
}

type mock func(string) postgresstoretest.User

func (fixture *sessionFixture) seed(t *testing.T, makeUser mock, hasher *password.Hasher, plaintext string) {
	t.Helper()
	hash, err := hasher.Hash(t.Context(), plaintext)
	must(t, err)
	fixture.user = makeUser(hash)
	fixture.userID = postgresstoretest.InsertUser(t, fixture.pool, fixture.user)
	fixture.input = session.LoginInput{Identifier: fixture.user.Username, Password: plaintext}
}

func verifiedFixture(t *testing.T) *sessionFixture {
	t.Helper()
	fixture := newFixture(t)
	fixture.seed(t, mocks.Verified, fixture.config.Passwords, " "+rand.Text()+" ")
	return fixture
}

func legacyFixture(t *testing.T, makeUser mock) *sessionFixture {
	t.Helper()
	fixture := newFixture(t)
	config := fastConfig()
	config.WriteBcrypt = true
	fixture.seed(t, makeUser, newHasher(t, config), rand.Text())
	return fixture
}

func (fixture *sessionFixture) upgrade(t *testing.T) {
	t.Helper()
	config := fastConfig()
	config.UpgradeBcrypt = true
	fixture.config.Passwords = newHasher(t, config)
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
	next, err := fixture.service.Refresh(t.Context(), grant.RefreshToken)
	must(t, err)
	return next
}

func (fixture *sessionFixture) exec(t *testing.T, query string, arguments ...any) {
	t.Helper()
	_, err := fixture.pool.Exec(t.Context(), query, arguments...)
	must(t, err)
}

func (fixture *sessionFixture) wantRows(t *testing.T, count int) []row {
	t.Helper()
	rows, err := fixture.pool.Query(t.Context(), mocks.ReadRows)
	must(t, err)
	defer rows.Close()
	var records []row
	for rows.Next() {
		var record row
		must(t, rows.Scan(&record.tokenID, &record.owner, &record.hash, &record.issued, &record.expires, &record.persistent, &record.revoked, &record.link))
		records = append(records, record)
	}
	must(t, rows.Err())
	if len(records) != count {
		t.Fatalf("got %d rows, want %d", len(records), count)
	}
	return records
}

func (fixture *sessionFixture) storedPasswordHash(t *testing.T) string {
	t.Helper()
	var hash string
	var credentialVersion int
	must(t, fixture.pool.QueryRow(t.Context(), mocks.ReadHash, fixture.userID).Scan(&hash, &credentialVersion))
	if credentialVersion != fixture.user.CredentialVersion {
		t.Errorf("credential version changed to %d", credentialVersion)
	}
	return hash
}

func (fixture *sessionFixture) wantClaims(t *testing.T, grant session.Grant, credentialVersion int) {
	t.Helper()
	claims, err := fixture.config.AccessTokens.Parse(grant.AccessToken)
	must(t, err)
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

func (entry event) hasOwner(userID int64) bool {
	if userID == 0 {
		return entry.ID == nil
	}
	return entry.ID != nil && *entry.ID == userID
}

func (fixture *sessionFixture) wantEvent(t *testing.T, level, message, reason string, userID int64, secrets ...string) {
	t.Helper()
	defer fixture.logs.Reset()
	var entry event
	must(t, json.Unmarshal(fixture.logs.Bytes(), &entry))
	if entry.Message != message {
		t.Errorf("message = %q, want %q", entry.Message, message)
	}
	if entry.Level != level || entry.Reason != reason {
		t.Errorf("got %s %q, want %s %q", entry.Level, entry.Reason, level, reason)
	}
	if !entry.hasOwner(userID) {
		t.Error("incorrect logged user_id")
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(fixture.logs.String(), secret) {
			t.Error("sensitive log field")
		}
	}
}

func (fixture *sessionFixture) wantSilent(t *testing.T) {
	t.Helper()
	if fixture.logs.Len() != 0 {
		t.Error("unexpected log")
	}
}

func (record row) active() bool { return record.revoked == nil && record.link == nil }

func (record row) revokedAt(timestamp time.Time) bool {
	return record.revoked != nil && record.revoked.Equal(timestamp)
}

func (record row) pointsTo(next row) bool { return record.link != nil && *record.link == next.tokenID }

func (record row) matches(grant session.Grant, issued, expires time.Time, persistent bool, secretKey []byte) bool {
	return record.owner == grant.UserID && record.hash == digest(secretKey, grant.RefreshToken) && record.issued.Equal(issued) && record.expires.Equal(expires) && grant.RefreshExpiresAt.Equal(expires) && grant.Persistent == persistent && record.persistent == persistent
}

type constraint struct{ title, name, query string }

var (
	insertFailure = constraint{"should roll back on insert failure", "must_persist", mocks.RequirePersistent}
	commitFailure = constraint{"should roll back on commit failure", "one_session", mocks.RequireUnique}
)

func wantViolation(t *testing.T, grant session.Grant, err error, name string) {
	t.Helper()
	var postgresError *pgconn.PgError
	if grant != (session.Grant{}) || !errors.As(err, &postgresError) || postgresError.ConstraintName != name {
		t.Fatalf("expected empty grant and %s, got %v", name, err)
	}
}

func (fixture *sessionFixture) other(t *testing.T) session.Grant {
	t.Helper()
	user := mocks.Bcrypt(fixture.user.PasswordHash)
	userID := postgresstoretest.InsertUser(t, fixture.pool, user)
	grant, err := fixture.service.Login(t.Context(), session.LoginInput{Identifier: user.Username, Password: fixture.input.Password, Remember: true})
	must(t, err)
	if grant.UserID != userID {
		t.Fatal("wrong second owner")
	}
	return grant
}

func (fixture *sessionFixture) observe(t *testing.T, hook func()) {
	t.Helper()
	config := fastConfig()
	config.UpgradeBcrypt = true
	var ready bool
	config.OnHashStart = func() {
		if ready {
			hook()
		}
	}
	fixture.config.Passwords = newHasher(t, config)
	fixture.build(t)
	ready = true
}

func digest(key []byte, token string) string {
	authenticator := hmac.New(sha256.New, key)
	authenticator.Write([]byte(token))
	return hex.EncodeToString(authenticator.Sum(nil))
}

func (fixture *sessionFixture) wantGrant(t *testing.T, grant session.Grant, err error) {
	t.Helper()
	must(t, err)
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
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.config.Logger)
	fixture.config.Now = nil
	fixture.config.Logger = nil
	fixture.build(t)
	return fixture
}

func (fixture *sessionFixture) probeHashes(t *testing.T) *int {
	t.Helper()
	var calls int
	fixture.observe(t, func() {
		calls++
		fixture.exec(t, mocks.Probe, fixture.userID)
	})
	return &calls
}

func wantHashStarts(t *testing.T, calls, expected int) {
	t.Helper()
	if calls != expected {
		t.Errorf("hash starts = %d, want %d", calls, expected)
	}
}

func (fixture *sessionFixture) wantSession(t *testing.T, grant session.Grant, lifetime time.Duration) {
	t.Helper()
	fixture.wantClaims(t, grant, fixture.user.CredentialVersion)
	record := fixture.wantRows(t, 1)[0]
	if !record.active() || !record.matches(grant, fixture.now, fixture.now.Add(lifetime), fixture.input.Remember, fixture.config.TokenHashKey) {
		t.Error("incorrect session fields")
	}
}

func (fixture *sessionFixture) wantMatchingPassword(t *testing.T) string {
	t.Helper()
	hash := fixture.storedPasswordHash(t)
	match, err := fixture.config.Passwords.Verify(t.Context(), fixture.input.Password, hash)
	must(t, err)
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
	if !record.active() || record.hash != digest(fixture.config.TokenHashKey, original.RefreshToken) {
		t.Error("changed original session")
	}
}

func (fixture *sessionFixture) changeCredentialsDuringLogin(t *testing.T, query string) (string, *bool) {
	t.Helper()
	const timeout = 2 * time.Second
	expected := fixture.user.PasswordHash
	arguments := []any{fixture.userID}
	if query == mocks.Replace {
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
		must(t, err)
		updated = true
	})
	return expected, &updated
}

func (fixture *sessionFixture) seedInactiveUsers(t *testing.T) (int64, string, string) {
	t.Helper()
	unverified := mocks.Unverified(fixture.user.PasswordHash)
	userID := postgresstoretest.InsertUser(t, fixture.pool, unverified)
	deleted := mocks.Deleted(fixture.user.PasswordHash)
	postgresstoretest.InsertUser(t, fixture.pool, deleted)
	return userID, unverified.Username, deleted.Username
}

func sessionLifetimeFixture(t *testing.T, sessionLifetime, rememberedLifetime time.Duration, persistent bool) *sessionFixture {
	t.Helper()
	fixture := verifiedFixture(t)
	fixture.config.SessionLifetime = sessionLifetime
	fixture.config.RememberedLifetime = rememberedLifetime
	fixture.input.Remember = persistent
	if persistent {
		fixture.input.Identifier = fixture.user.Email
	}
	fixture.input.Identifier = " " + strings.ToUpper(fixture.input.Identifier) + " "
	return fixture
}
