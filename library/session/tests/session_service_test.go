package sessiontests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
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
	epoch             = 1800000000
	day               = 24 * time.Hour
	month             = 30 * day
	ordinary          = false
	remember          = true
	keySize           = 32
	memory            = 64
	iterations        = 1
	lanes             = 1
	workers           = 2
	empty             = ""
	space             = " "
	info              = "INFO"
	warn              = "WARN"
	readRows          = "SELECT refresh_token_id,user_id,token_hash,issued_at,expires_at,persistent,revoked_at,replaced_by FROM refresh_token ORDER BY refresh_token_id"
	readHash          = "SELECT password_hash,credential_version FROM app_user WHERE user_id=$1"
	bump              = "UPDATE app_user SET credential_version=credential_version+1 WHERE user_id=$1"
	changed           = ": credential version mismatch"
	softDelete        = "UPDATE app_user SET deleted_at=NOW() WHERE user_id=$1"
	requirePersistent = "ALTER TABLE refresh_token ADD CONSTRAINT must_persist CHECK (persistent) NOT VALID"
	requireUnique     = "ALTER TABLE refresh_token ADD CONSTRAINT one_session UNIQUE (user_id) DEFERRABLE INITIALLY DEFERRED"
	requireUnlinked   = "ALTER TABLE refresh_token ADD CONSTRAINT no_link CHECK (replaced_by IS NULL)"
	requireActive     = "ALTER TABLE refresh_token ADD CONSTRAINT no_revoke CHECK (revoked_at IS NULL) NOT VALID"
)

type fixture struct {
	pool    *pgxpool.Pool
	config  session.Config
	service *session.Service
	now     time.Time
	logs    bytes.Buffer
	user    postgresstoretest.User
	id      int64
	input   session.LoginInput
}
type row struct {
	id, owner       int64
	hash            string
	issued, expires time.Time
	persistent      bool
	revoked         *time.Time
	link            *int64
}

const (
	loginMessage   = "logged in"
	rotateMessage  = "rotated refresh token"
	logoutMessage  = "logged out"
	revokeMessage  = "revoked sessions"
	loginWarning   = "refused login"
	refreshWarning = "refused refresh"
)

type event struct {
	Message string `json:"msg"`
	Level   string `json:"level"`
	Reason  string `json:"reason"`
	ID      *int64 `json:"user_id"`
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fast() password.Config {
	return password.Config{Argon2MemoryKiB: memory, Argon2Time: iterations, Argon2Threads: lanes}
}

func hasher(t *testing.T, c password.Config) *password.Hasher {
	t.Helper()
	h, err := password.NewHasher(c)
	check(t, err)
	return h
}

func key(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, keySize)
	_, err := rand.Read(b)
	check(t, err)
	return b
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{pool: postgresstoretest.NewPool(t), now: time.Unix(epoch, 0).UTC()}
	now := func() time.Time { return f.now }
	issuer, err := accesstoken.NewIssuer(accesstoken.Config{Secret: key(t), Issuer: rand.Text(), Audience: rand.Text(), Lifetime: time.Hour, Now: now})
	check(t, err)
	f.config = session.Config{Store: postgresstore.New(f.pool), Passwords: hasher(t, fast()), AccessTokens: issuer, TokenHashKey: key(t), Now: now, Logger: slog.New(slog.NewJSONHandler(&f.logs, nil))}
	f.build(t)
	return f
}

func (f *fixture) build(t *testing.T) {
	t.Helper()
	s, err := session.NewService(f.config)
	check(t, err)
	f.service = s
}

type mock func(string) postgresstoretest.User

func (f *fixture) seed(t *testing.T, makeUser mock, h *password.Hasher, plain string) {
	t.Helper()
	hash, err := h.Hash(t.Context(), plain)
	check(t, err)
	f.user = makeUser(hash)
	f.id = postgresstoretest.InsertUser(t, f.pool, f.user)
	f.input = session.LoginInput{Identifier: f.user.Username, Password: plain}
}

func verified(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	f.seed(t, mocks.Verified, f.config.Passwords, space+rand.Text()+space)
	return f
}

func legacy(t *testing.T, makeUser mock) *fixture {
	t.Helper()
	f := setup(t)
	c := fast()
	c.WriteBcrypt = true
	f.seed(t, makeUser, hasher(t, c), rand.Text())
	return f
}

func (f *fixture) upgrade(t *testing.T) {
	t.Helper()
	c := fast()
	c.UpgradeBcrypt = true
	f.config.Passwords = hasher(t, c)
	f.build(t)
}

func (f *fixture) login(t *testing.T, persistent bool) session.Grant {
	t.Helper()
	input := f.input
	input.Remember = persistent
	g, err := f.service.Login(t.Context(), input)
	check(t, err)
	if g.UserID != f.id || g.RefreshToken == empty || g.AccessToken == empty {
		t.Fatal("incomplete grant")
	}
	return g
}

func (f *fixture) rotate(t *testing.T, g session.Grant) session.Grant {
	t.Helper()
	next, err := f.service.Refresh(t.Context(), g.RefreshToken)
	check(t, err)
	return next
}

func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := f.pool.Exec(t.Context(), query, args...)
	check(t, err)
}

func (f *fixture) rows(t *testing.T, count int) []row {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), readRows)
	check(t, err)
	defer rows.Close()
	var records []row
	for rows.Next() {
		var r row
		check(t, rows.Scan(&r.id, &r.owner, &r.hash, &r.issued, &r.expires, &r.persistent, &r.revoked, &r.link))
		records = append(records, r)
	}
	check(t, rows.Err())
	if len(records) != count {
		t.Fatalf("got %d rows, want %d", len(records), count)
	}
	return records
}

func (f *fixture) stored(t *testing.T) string {
	t.Helper()
	var hash string
	var v int
	check(t, f.pool.QueryRow(t.Context(), readHash, f.id).Scan(&hash, &v))
	if v != f.user.CredentialVersion {
		t.Errorf("credential version changed to %d", v)
	}
	return hash
}

func (f *fixture) claims(t *testing.T, g session.Grant, v int) {
	t.Helper()
	claims, err := f.config.AccessTokens.Parse(g.AccessToken)
	check(t, err)
	if claims.UserID != f.id || claims.CredentialVersion != v {
		t.Errorf("unexpected claims %+v", claims)
	}
}

func refused(t *testing.T, g session.Grant, err, want error) {
	t.Helper()
	if g != (session.Grant{}) || !errors.Is(err, want) {
		t.Errorf("expected empty grant and %v, got error %v", want, err)
	}
}

func (f *fixture) deny(t *testing.T, input session.LoginInput, want error) {
	t.Helper()
	g, err := f.service.Login(t.Context(), input)
	refused(t, g, err, want)
	f.rows(t, 0)
}

func (f *fixture) invalid(t *testing.T, token string) {
	t.Helper()
	g, err := f.service.Refresh(t.Context(), token)
	refused(t, g, err, session.ErrInvalidRefreshToken)
}

func (e event) hasOwner(id int64) bool {
	if id == 0 {
		return e.ID == nil
	}
	return e.ID != nil && *e.ID == id
}

func (f *fixture) event(t *testing.T, level, message, reason string, id int64, secrets ...string) {
	t.Helper()
	defer f.logs.Reset()
	var e event
	check(t, json.Unmarshal(f.logs.Bytes(), &e))
	if e.Message != message {
		t.Errorf("message = %q, want %q", e.Message, message)
	}
	if e.Level != level || e.Reason != reason {
		t.Errorf("got %s %q, want %s %q", e.Level, e.Reason, level, reason)
	}
	if !e.hasOwner(id) {
		t.Error("incorrect logged user_id")
	}
	for _, secret := range secrets {
		if secret != empty && strings.Contains(f.logs.String(), secret) {
			t.Error("sensitive log field")
		}
	}
}

func (f *fixture) silent(t *testing.T) {
	t.Helper()
	if f.logs.Len() != 0 {
		t.Error("unexpected log")
	}
}
func (r row) active() bool                { return r.revoked == nil && r.link == nil }
func (r row) revokedAt(at time.Time) bool { return r.revoked != nil && r.revoked.Equal(at) }
func (r row) pointsTo(next row) bool      { return r.link != nil && *r.link == next.id }
func (r row) matches(g session.Grant, issued, expires time.Time, persistent bool, key []byte) bool {
	return r.owner == g.UserID && r.hash == digest(key, g.RefreshToken) && r.issued.Equal(issued) && r.expires.Equal(expires) && g.RefreshExpiresAt.Equal(expires) && g.Persistent == persistent && r.persistent == persistent
}

func TestShouldRejectInvalidSessionConfig(t *testing.T) {
	f := setup(t)
	const short = "session: token hash key requires 32 bytes or more"
	const tooBrief = time.Second - time.Nanosecond
	for _, tc := range []struct {
		name   string
		change func(*session.Config)
		want   string
	}{
		{"should require store", func(c *session.Config) { c.Store = nil }, "session: missing session store"},
		{"should require hasher", func(c *session.Config) { c.Passwords = nil }, "session: missing password hasher"},
		{"should require issuer", func(c *session.Config) { c.AccessTokens = nil }, "session: missing access tokens"},
		{"should reject short key", func(c *session.Config) { c.TokenHashKey = c.TokenHashKey[:keySize-1] }, short},
		{"should reject negative remembered lifetime", func(c *session.Config) { c.RememberedLifetime = -time.Second }, "session: negative remembered lifetime"},
		{"should reject negative lifetime", func(c *session.Config) { c.SessionLifetime = -time.Second }, "session: negative session lifetime"},
		{"should reject short session lifetime", func(c *session.Config) { c.SessionLifetime = tooBrief }, "session: session lifetime requires at least one second"},
		{"should reject short remembered lifetime", func(c *session.Config) { c.RememberedLifetime = tooBrief }, "session: remembered lifetime requires at least one second"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := f.config
			tc.change(&c)
			s, err := session.NewService(c)
			if s != nil || err == nil || err.Error() != tc.want {
				t.Errorf("configuration error: %v", err)
			}
		})
	}
}

func TestShouldUseDefaults(t *testing.T) {
	f := verified(t)
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	slog.SetDefault(f.config.Logger)
	f.config.Now = nil
	f.config.Logger = nil
	f.build(t)
	before := time.Now()

	g := f.login(t, ordinary)

	after := time.Now()
	if g.RefreshExpiresAt.Before(before.Add(day)) || g.RefreshExpiresAt.After(after.Add(day)) {
		t.Errorf("refresh deadline = %v, want between %v and %v", g.RefreshExpiresAt, before.Add(day), after.Add(day))
	}
	f.event(t, info, loginMessage, empty, f.id)
}

func TestShouldIssueVerifiedSessions(t *testing.T) {
	const short = 2 * time.Hour
	const long = 3 * day
	for _, tc := range []struct {
		name                            string
		persistent                      bool
		sessionLife, rememberLife, want time.Duration
	}{
		{"should default ordinary", ordinary, 0, 0, day}, {"should default remembered", remember, 0, 0, month}, {"should override ordinary", ordinary, short, long, short}, {"should override remembered", remember, short, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := verified(t)
			f.config.SessionLifetime = tc.sessionLife
			f.config.RememberedLifetime = tc.rememberLife
			if tc.persistent {
				f.input.Identifier = f.user.Email
			}
			f.input.Identifier = space + strings.ToUpper(f.input.Identifier) + space
			const verify = 1
			g := f.probeLogin(t, tc.persistent, verify)
			f.claims(t, g, f.user.CredentialVersion)
			r := f.rows(t, 1)[0]
			if !r.active() || !r.matches(g, f.now, f.now.Add(tc.want), tc.persistent, f.config.TokenHashKey) {
				t.Error("incorrect session fields")
			}
		})
	}
}

func TestShouldStoreOnlyRefreshDigests(t *testing.T) {
	f := verified(t)
	original := slices.Clone(f.config.TokenHashKey)
	clear(f.config.TokenHashKey)
	a, b := f.login(t, ordinary), f.login(t, ordinary)
	rows := f.rows(t, 2)
	if a.RefreshToken == b.RefreshToken || rows[0].hash != digest(original, a.RefreshToken) || rows[1].hash != digest(original, b.RefreshToken) {
		t.Error("incorrect stored digests")
	}
}

func TestShouldHideUnknownUsers(t *testing.T) {
	f := verified(t)
	for _, makeUser := range []mock{mocks.Deleted, mocks.Unverified} {
		postgresstoretest.InsertUser(t, f.pool, makeUser(f.user.PasswordHash))
	}
	for _, input := range []session.LoginInput{
		{Identifier: rand.Text(), Password: f.input.Password},
		{Identifier: f.user.Username + "\x00", Password: f.input.Password},
		{Identifier: f.user.Username + "\xff", Password: f.input.Password},
		{Identifier: mocks.Deleted(f.user.PasswordHash).Username, Password: f.input.Password},
		{Identifier: f.user.Username, Password: rand.Text()},
		{Identifier: mocks.Unverified(f.user.PasswordHash).Username, Password: rand.Text()},
	} {
		f.deny(t, input, session.ErrInvalidCredentials)
	}
}

func TestShouldCompareAbsentPasswords(t *testing.T) {
	f := setup(t)
	f.seed(t, mocks.Deleted, f.config.Passwords, rand.Text())
	var calls int
	c := fast()
	c.OnHashStart = func() { calls++ }
	f.config.Passwords = hasher(t, c)
	f.build(t)
	for _, id := range []string{rand.Text(), f.user.Username} {
		calls = 0
		f.deny(t, session.LoginInput{Identifier: id, Password: f.input.Password}, session.ErrInvalidCredentials)
		if calls != 1 {
			t.Errorf("dummy comparisons: %d", calls)
		}
	}
}

func TestShouldReportCorruptHashes(t *testing.T) {
	const corrupt = "UPDATE app_user SET password_hash=$1 WHERE user_id=$2"
	f := verified(t)
	f.exec(t, corrupt, rand.Text(), f.id)
	f.deny(t, f.input, password.ErrHashMalformed)
}

func TestShouldRequireVerifiedEmail(t *testing.T) {
	f := legacy(t, mocks.Unverified)
	f.upgrade(t)
	f.deny(t, f.input, session.ErrEmailNotVerified)
	if f.stored(t) != f.user.PasswordHash {
		t.Error("unverified hash changed")
	}
}

func TestShouldUpgradeBcryptAtLogin(t *testing.T) {
	const argon = "$argon2id$"
	for _, upgrade := range []bool{true, false} {
		f := legacy(t, mocks.Bcrypt)
		var g session.Grant
		if upgrade {
			const verifyAndUpgrade = 2
			g = f.probeLogin(t, ordinary, verifyAndUpgrade)
		} else {
			g = f.login(t, ordinary)
		}
		f.claims(t, g, f.user.CredentialVersion)
		hash := f.stored(t)
		match, err := f.config.Passwords.Verify(t.Context(), f.input.Password, hash)
		check(t, err)
		if !match.Matches || strings.HasPrefix(hash, argon) != upgrade || !upgrade && hash != f.user.PasswordHash {
			t.Error("unexpected hash upgrade")
		}
	}
}

type constraint struct{ title, name, query string }

var (
	insertFailure = constraint{"should roll back on insert failure", "must_persist", requirePersistent}
	commitFailure = constraint{"should roll back on commit failure", "one_session", requireUnique}
)

func violation(t *testing.T, g session.Grant, err error, name string) {
	t.Helper()
	var db *pgconn.PgError
	if g != (session.Grant{}) || !errors.As(err, &db) || db.ConstraintName != name {
		t.Fatalf("expected empty grant and %s, got %v", name, err)
	}
}

func TestShouldAbortOnUpgradeFailure(t *testing.T) {
	const bcryptOnly = "ALTER TABLE app_user ADD CONSTRAINT bcrypt_only CHECK (password_hash LIKE '$2a$%')"
	f := legacy(t, mocks.Bcrypt)
	f.upgrade(t)
	f.exec(t, bcryptOnly)
	g, err := f.service.Login(t.Context(), f.input)
	violation(t, g, err, "bcrypt_only")
	f.rows(t, 0)
	if f.stored(t) != f.user.PasswordHash {
		t.Error("changed bcrypt hash")
	}
}

func TestShouldDiscardUncommittedSessions(t *testing.T) {
	for _, c := range []constraint{insertFailure, commitFailure} {
		t.Run(c.title, func(t *testing.T) {
			f := legacy(t, mocks.Bcrypt)
			original := f.login(t, ordinary)
			f.upgrade(t)
			f.exec(t, c.query)
			f.logs.Reset()
			g, err := f.service.Login(t.Context(), f.input)
			violation(t, g, err, c.name)
			f.silent(t)
			r := f.rows(t, 1)[0]
			if !r.active() || r.hash != digest(f.config.TokenHashKey, original.RefreshToken) || f.stored(t) != f.user.PasswordHash {
				t.Error("uncommitted login persisted")
			}
		})
	}
}

func TestShouldPreserveRefreshDeadline(t *testing.T) {
	for _, persistent := range []bool{ordinary, remember} {
		f := verified(t)
		const offset = time.Microsecond - time.Nanosecond
		f.now = f.now.Add(offset)
		old := f.login(t, persistent)
		f.now = f.now.Add(time.Minute - offset)
		f.exec(t, bump, f.id)
		g := f.rotate(t, old)
		f.claims(t, g, f.user.CredentialVersion+1)
		rows := f.rows(t, 2)
		a, b := rows[0], rows[1]
		if !old.RefreshExpiresAt.Equal(a.expires) || !g.RefreshExpiresAt.Equal(b.expires) {
			t.Errorf("deadline differences: login %v, refresh %v", old.RefreshExpiresAt.Sub(a.expires), g.RefreshExpiresAt.Sub(b.expires))
		}
		if !a.revokedAt(f.now) || !a.pointsTo(b) || !b.active() || a.hash == b.hash || !b.matches(g, f.now, old.RefreshExpiresAt, persistent, f.config.TokenHashKey) {
			t.Error("rotation lost deadline or link")
		}
	}
}

func TestShouldRejectInactiveRefreshTokens(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *fixture, string) string
	}{
		{"should reject an unknown token", func(_ *testing.T, _ *fixture, _ string) string { return rand.Text() }},
		{"should reject a deleted owner", func(t *testing.T, f *fixture, s string) string {
			t.Helper()
			f.exec(t, softDelete, f.id)
			return s
		}},
		{"should reject a token after logout", func(t *testing.T, f *fixture, s string) string {
			t.Helper()
			check(t, f.service.Logout(t.Context(), s))
			return s
		}},
		{"should reject a token at expiry", func(_ *testing.T, f *fixture, s string) string { f.now = f.now.Add(day); return s }},
		{"should reject an expired token", func(_ *testing.T, f *fixture, s string) string { f.now = f.now.Add(day + time.Second); return s }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := verified(t)
			sibling := f.login(t, remember)
			g := f.login(t, ordinary)
			f.invalid(t, tc.prepare(t, f, g.RefreshToken))
			r := f.rows(t, 2)[0]
			if !r.active() || r.hash != digest(f.config.TokenHashKey, sibling.RefreshToken) {
				t.Error("changed sibling")
			}
		})
	}
}

func TestShouldRejectEmptyRefreshWithoutStorage(t *testing.T) {
	f := setup(t)
	f.pool.Close()
	f.invalid(t, empty)
	f.event(t, warn, refreshWarning, "empty token", 0)
	check(t, f.service.Logout(t.Context(), empty))
	f.silent(t)
}

func TestShouldRollbackFailedRotation(t *testing.T) {
	for _, c := range []constraint{insertFailure, {"should roll back on link failure", "no_link", requireUnlinked}, commitFailure} {
		t.Run(c.title, func(t *testing.T) {
			f := verified(t)
			old := f.login(t, ordinary)
			f.exec(t, c.query)
			f.logs.Reset()
			g, err := f.service.Refresh(t.Context(), old.RefreshToken)
			violation(t, g, err, c.name)
			f.silent(t)
			r := f.rows(t, 1)[0]
			if !r.active() || r.hash != digest(f.config.TokenHashKey, old.RefreshToken) {
				t.Error("rotation changed original")
			}
		})
	}
}

func (f *fixture) other(t *testing.T) session.Grant {
	t.Helper()
	user := mocks.Bcrypt(f.user.PasswordHash)
	id := postgresstoretest.InsertUser(t, f.pool, user)
	g, err := f.service.Login(t.Context(), session.LoginInput{Identifier: user.Username, Password: f.input.Password, Remember: true})
	check(t, err)
	if g.UserID != id {
		t.Fatal("wrong second owner")
	}
	return g
}

func (f *fixture) checkAccess(t *testing.T, owner, other session.Grant) {
	t.Helper()
	id, err := f.service.CheckAccessToken(t.Context(), owner.AccessToken)
	want := accesstoken.ErrInvalid.Error() + changed
	if id != 0 || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != want {
		t.Errorf("revoked access: %d %v, want %s", id, err, want)
	}
	id, err = f.service.CheckAccessToken(t.Context(), other.AccessToken)
	check(t, err)
	if id != other.UserID {
		t.Errorf("other user = %d, want %d", id, other.UserID)
	}
}

func TestShouldContainRefreshReplay(t *testing.T) {
	t.Run("should revoke sessions for deleted owner", func(t *testing.T) {
		f := verified(t)
		first := f.login(t, ordinary)
		f.rotate(t, first)
		f.login(t, remember)
		f.exec(t, softDelete, f.id)
		f.logs.Reset()
		f.invalid(t, first.RefreshToken)
		const state = "SELECT credential_version, (SELECT count(*) FROM refresh_token WHERE user_id=$1 AND revoked_at IS NULL) FROM app_user WHERE user_id=$1"
		var version, active int
		check(t, f.pool.QueryRow(t.Context(), state, f.id).Scan(&version, &active))
		if active != 0 || version != f.user.CredentialVersion+1 {
			t.Errorf("active = %d, version = %d, want 0, %d", active, version, f.user.CredentialVersion+1)
		}
		f.event(t, warn, refreshWarning, "token replay", f.id)
	})

	f := verified(t)
	old := f.login(t, ordinary)
	f.login(t, remember)
	other := f.other(t)
	f.now = f.now.Add(time.Minute)
	rotated := f.now
	f.rotate(t, old)
	f.now = old.RefreshExpiresAt.Add(time.Second)
	f.invalid(t, old.RefreshToken)
	rows := f.rows(t, 4)
	if !rows[0].revokedAt(rotated) || !rows[0].pointsTo(rows[3]) || !rows[1].revokedAt(f.now) || !rows[3].revokedAt(f.now) || !rows[2].active() || rows[2].owner != other.UserID {
		t.Error("replay containment crossed owner or missed session")
	}
	f.now = rotated
	f.checkAccess(t, old, other)
}

func TestShouldExposeFailedReplayRevocation(t *testing.T) {
	f := verified(t)
	old := f.login(t, ordinary)
	f.login(t, remember)
	f.rotate(t, old)
	f.exec(t, requireActive)
	f.logs.Reset()
	g, err := f.service.Refresh(t.Context(), old.RefreshToken)
	refused(t, g, err, session.ErrInvalidRefreshToken)
	violation(t, g, err, "no_revoke")
	f.event(t, warn, refreshWarning, "token replay", f.id)
	rows := f.rows(t, 3)
	if !rows[1].active() || !rows[2].active() {
		t.Error("failed revocation persisted")
	}
}

func TestShouldAllowOneConcurrentRotation(t *testing.T) {
	f := verified(t)
	old := f.login(t, ordinary)
	type result struct {
		grant session.Grant
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, workers)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for range workers {
		go func() { <-start; g, err := f.service.Refresh(ctx, old.RefreshToken); results <- result{g, err} }()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	check(t, a.err)
	refused(t, b.grant, b.err, session.ErrInvalidRefreshToken)
	rows := f.rows(t, 2)
	if a.grant.UserID != f.id || !rows[0].pointsTo(rows[1]) || !rows[0].revokedAt(f.now) || !rows[1].revokedAt(f.now) || rows[1].hash != digest(f.config.TokenHashKey, a.grant.RefreshToken) {
		t.Error("expected one revoked successor")
	}
}

func (f *fixture) loginWarnings(t *testing.T) {
	t.Helper()
	unverified := mocks.Unverified(f.user.PasswordHash)
	id := postgresstoretest.InsertUser(t, f.pool, unverified)
	deleted := mocks.Deleted(f.user.PasswordHash)
	postgresstoretest.InsertUser(t, f.pool, deleted)
	for _, tc := range []struct {
		identifier, plain, reason string
		id                        int64
		err                       error
	}{
		{rand.Text(), f.input.Password, "user not found", 0, session.ErrInvalidCredentials},
		{deleted.Username, f.input.Password, "user not found", 0, session.ErrInvalidCredentials},
		{f.user.Username, rand.Text(), "wrong password", f.id, session.ErrInvalidCredentials},
		{unverified.Username, f.input.Password, "email not verified", id, session.ErrEmailNotVerified},
	} {
		f.deny(t, session.LoginInput{Identifier: tc.identifier, Password: tc.plain}, tc.err)
		f.event(t, warn, loginWarning, tc.reason, tc.id, tc.identifier, tc.plain, f.user.PasswordHash)
	}
}

func TestShouldLogSessionEvents(t *testing.T) {
	f := verified(t)
	check(t, f.service.RevokeAll(t.Context(), f.id+1))
	f.silent(t)
	f.loginWarnings(t)
	g := f.login(t, ordinary)
	secrets := []string{f.user.Username, f.input.Password, g.AccessToken, g.RefreshToken, digest(f.config.TokenHashKey, g.RefreshToken)}
	f.event(t, info, loginMessage, empty, f.id, secrets...)
	next := f.rotate(t, g)
	secrets = append(secrets, next.AccessToken, next.RefreshToken, digest(f.config.TokenHashKey, next.RefreshToken))
	f.event(t, info, rotateMessage, empty, f.id, secrets...)
	f.invalid(t, g.RefreshToken)
	f.event(t, warn, refreshWarning, "token replay", f.id, secrets...)
	f.invalid(t, next.RefreshToken)
	f.event(t, warn, refreshWarning, "token revoked", f.id, secrets...)
	check(t, f.service.RevokeAll(t.Context(), f.id))
	f.event(t, info, revokeMessage, empty, f.id, secrets...)
	fresh := f.login(t, ordinary)
	f.logs.Reset()
	f.now = fresh.RefreshExpiresAt
	secrets = append(secrets, fresh.RefreshToken, digest(f.config.TokenHashKey, fresh.RefreshToken))
	f.invalid(t, fresh.RefreshToken)
	f.event(t, warn, refreshWarning, "token expired", f.id, secrets...)
	f.exec(t, softDelete, f.id)
	f.invalid(t, fresh.RefreshToken)
	f.event(t, warn, refreshWarning, "owner not found", 0, secrets...)
	f.invalid(t, empty)
	f.event(t, warn, refreshWarning, "empty token", 0, secrets...)
}

func TestShouldLogoutOneSession(t *testing.T) {
	t.Run("should revoke the successor after rotation", func(t *testing.T) {
		f := verified(t)
		first := f.login(t, ordinary)
		next := f.rotate(t, first)
		f.login(t, remember)
		f.logs.Reset()
		check(t, f.service.Logout(t.Context(), first.RefreshToken))
		f.event(t, info, logoutMessage, empty, 0, first.RefreshToken, next.RefreshToken)
		f.invalid(t, next.RefreshToken)
		rows := f.rows(t, 3)
		if !rows[1].revokedAt(f.now) || !rows[2].active() {
			t.Error("logout missed successor or revoked another session")
		}
	})

	f := verified(t)
	old := f.login(t, ordinary)
	f.login(t, ordinary)
	f.logs.Reset()
	when := f.now
	check(t, f.service.Logout(t.Context(), old.RefreshToken))
	f.event(t, info, logoutMessage, empty, 0, old.RefreshToken, digest(f.config.TokenHashKey, old.RefreshToken))
	f.now = f.now.Add(time.Minute)
	for _, token := range []string{old.RefreshToken, rand.Text()} {
		check(t, f.service.Logout(t.Context(), token))
		f.silent(t)
	}
	r := f.rows(t, 2)
	if !r[0].revokedAt(when) || !r[1].active() {
		t.Error("logout changed wrong row or time")
	}
}

func TestShouldRevokeOwnerSessions(t *testing.T) {
	f := verified(t)
	prior := f.login(t, ordinary)
	f.login(t, ordinary)
	f.login(t, remember)
	other := f.other(t)
	when := f.now
	check(t, f.service.Logout(t.Context(), prior.RefreshToken))
	f.now = f.now.Add(time.Minute)
	check(t, f.service.RevokeAll(t.Context(), f.id))
	r := f.rows(t, 4)
	if !r[0].revokedAt(when) || !r[1].revokedAt(f.now) || !r[2].revokedAt(f.now) || !r[3].active() || r[3].owner != other.UserID {
		t.Error("incorrect bulk revocation")
	}
	f.checkAccess(t, prior, other)
}

func TestShouldCheckLiveCredentials(t *testing.T) {
	const missing = ": user not found"
	for _, tc := range []struct{ name, query, suffix string }{
		{"should reject a stale credential version", bump, changed}, {"should reject a soft-deleted user", softDelete, missing}, {"should reject a malformed access token", empty, empty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := verified(t)
			token := f.login(t, ordinary).AccessToken
			id, err := f.service.CheckAccessToken(t.Context(), token)
			check(t, err)
			if id != f.id {
				t.Error("incorrect live owner")
			}
			want := accesstoken.ErrInvalid.Error() + tc.suffix
			if tc.query == empty {
				token = rand.Text()
				_, parseErr := f.config.AccessTokens.Parse(token)
				want = parseErr.Error()
			} else {
				f.exec(t, tc.query, f.id)
			}
			id, err = f.service.CheckAccessToken(t.Context(), token)
			if id != 0 || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != want {
				t.Errorf("invalid access: %d %v, want %s", id, err, want)
			}
		})
	}
}

func TestShouldPreserveStoreFailures(t *testing.T) {
	t.Run("should return the user lookup error", func(t *testing.T) {
		const rename = "ALTER TABLE app_user RENAME COLUMN password_hash TO previous_hash"
		const undefinedColumn = "42703"
		f := verified(t)
		f.exec(t, rename)
		g, err := f.service.Login(t.Context(), f.input)
		dbErr, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || dbErr.Code != undefinedColumn || g != (session.Grant{}) {
			t.Errorf("user lookup error = %v, want undefined column and no grant", err)
		}
		f.rows(t, 0)
	})
	f := verified(t)
	old := f.login(t, ordinary)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g, err := f.service.Login(ctx, f.input)
	refused(t, g, err, context.Canceled)
	g, err = f.service.Refresh(ctx, old.RefreshToken)
	refused(t, g, err, context.Canceled)
	id, err := f.service.CheckAccessToken(ctx, old.AccessToken)
	if id != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("version read: %d %v", id, err)
	}
	for _, err := range []error{f.service.Logout(ctx, old.RefreshToken), f.service.RevokeAll(ctx, f.id)} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("revocation: %v", err)
		}
	}
	r := f.rows(t, 1)[0]
	if !r.active() || r.hash != digest(f.config.TokenHashKey, old.RefreshToken) || f.stored(t) != f.user.PasswordHash {
		t.Error("cancelled operation changed state")
	}
}

func (f *fixture) observe(t *testing.T, hook func()) {
	t.Helper()
	c := fast()
	c.UpgradeBcrypt = true
	var ready bool
	c.OnHashStart = func() {
		if ready {
			hook()
		}
	}
	f.config.Passwords = hasher(t, c)
	f.build(t)
	ready = true
}

func (f *fixture) probeLogin(t *testing.T, persistent bool, starts int) session.Grant {
	t.Helper()
	const probe = "SELECT 1 FROM app_user WHERE user_id = $1 FOR UPDATE NOWAIT"
	var calls int
	f.observe(t, func() {
		calls++
		f.exec(t, probe, f.id)
	})
	g := f.login(t, persistent)
	if calls != starts {
		t.Errorf("hash starts = %d, want %d", calls, starts)
	}
	return g
}

func TestShouldRejectChangedCredentials(t *testing.T) {
	const changed = "credentials changed"
	const unverified = "email not verified"
	const replace = "UPDATE app_user SET password_hash=$2 WHERE user_id=$1"
	const unverify = "UPDATE app_user SET email_verified_at=NULL WHERE user_id=$1"
	const timeout = 2 * time.Second
	for _, tc := range []struct {
		name, query, reason string
		want                error
	}{
		{"should reject a changed password", replace, changed, session.ErrInvalidCredentials},
		{"should reject a deleted user", softDelete, changed, session.ErrInvalidCredentials},
		{"should require email verification again", unverify, unverified, session.ErrEmailNotVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := legacy(t, mocks.Bcrypt)
			want := f.user.PasswordHash
			args := []any{f.id}
			if tc.query == replace {
				want = rand.Text()
				args = append(args, want)
			}
			var updated bool
			f.observe(t, func() {
				if updated {
					return
				}
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				defer cancel()
				_, err := f.pool.Exec(ctx, tc.query, args...)
				check(t, err)
				updated = true
			})
			f.deny(t, f.input, tc.want)
			f.event(t, warn, loginWarning, tc.reason, f.id, f.input.Identifier, f.input.Password, f.user.PasswordHash)
			if !updated || f.stored(t) != want {
				t.Error("login overwrote the concurrent update")
			}
		})
	}
}
