package postgresstoretests

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	seedToken = `INSERT INTO refresh_token (token_hash, user_id, expires_at, issued_at, persistent)
VALUES ($1, $2, $3, $4, $5)
RETURNING refresh_token_id;`
	probeUser = `SELECT 1
FROM app_user
WHERE user_id = $1
FOR UPDATE NOWAIT;`
	probeToken = `SELECT refresh_token_id
FROM refresh_token
WHERE refresh_token_id = $1
FOR UPDATE NOWAIT;`
	readUser = `SELECT password_hash,
       credential_version
FROM app_user
WHERE user_id = $1;`
	readTokens = `SELECT refresh_token_id,
       token_hash,
       user_id,
       issued_at,
       expires_at,
       persistent,
       revoked_at,
       replaced_by
FROM refresh_token
ORDER BY refresh_token_id;`
	lockUnavailable = "55P03"
	duplicateKey    = "23505"
	contenders      = 2
	testTimeout     = 10 * time.Second
	version         = 7
	domain          = "@example.test"
	epoch           = 1800000000
	micros          = 123000
	holdUser        = "SELECT user_id FROM app_user WHERE user_id = $1 FOR UPDATE"
	waiting         = "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
	offset          = "ALTER TABLE refresh_token ALTER COLUMN refresh_token_id RESTART WITH 101"
)

var (
	issued = time.Unix(epoch, micros).UTC()
	at     = issued.Add(time.Minute)
	later  = at.Add(time.Minute)
)

type fixture struct {
	pool  *pgxpool.Pool
	store session.Store
	id    int64
	user  postgresstoretest.User
}

func person() postgresstoretest.User {
	return postgresstoretest.User{Username: rand.Text() + domain, Email: strings.ToLower(rand.Text()) + domain, PasswordHash: rand.Text(), EmailVerified: true, CredentialVersion: version}
}

func setup(t *testing.T) fixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	_, err := pool.Exec(t.Context(), offset)
	check(t, err)
	u := person()
	return fixture{pool, postgresstore.New(pool), postgresstoretest.InsertUser(t, pool, u), u}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tokenFor(id int64) session.NewRefreshToken {
	return session.NewRefreshToken{UserID: id, TokenHash: rand.Text(), IssuedAt: issued, ExpiresAt: issued.Add(time.Hour)}
}

func addToken(t *testing.T, pool *pgxpool.Pool, token session.NewRefreshToken) int64 {
	t.Helper()
	var id int64
	check(t, pool.QueryRow(t.Context(), seedToken, token.TokenHash, token.UserID, token.ExpiresAt, token.IssuedAt, token.Persistent).Scan(&id))
	return id
}

type record struct {
	session.NewRefreshToken
	id      int64
	revoked *time.Time
	link    *int64
}

func (f fixture) seed(t *testing.T, id int64) record {
	t.Helper()
	token := tokenFor(id)
	return record{NewRefreshToken: token, id: addToken(t, f.pool, token)}
}

func (f fixture) rows(t *testing.T, want ...record) {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), readTokens)
	check(t, err)
	defer rows.Close()
	var n int
	for rows.Next() {
		var r record
		check(t, rows.Scan(&r.id, &r.TokenHash, &r.UserID, &r.IssuedAt, &r.ExpiresAt, &r.Persistent, &r.revoked, &r.link))
		if n >= len(want) || !r.matches(want[n]) {
			t.Errorf("unexpected token row %d at position %d", r.id, n)
		}
		n++
	}
	check(t, rows.Err())
	if n != len(want) {
		t.Errorf("got %d rows, want %d", n, len(want))
	}
}

func (r record) matches(w record) bool {
	return r.id == w.id && r.UserID == w.UserID && r.TokenHash == w.TokenHash &&
		r.Persistent == w.Persistent && r.IssuedAt.Equal(w.IssuedAt) && r.ExpiresAt.Equal(w.ExpiresAt) &&
		sameTime(r.revoked, w.revoked) && same(r.link, w.link)
}

func sameTime(a, b *time.Time) bool {
	return a == b || a != nil && b != nil && a.Equal(*b)
}

func same[T comparable](a, b *T) bool { return a == b || a != nil && b != nil && *a == *b }
func probe(ctx context.Context, pool *pgxpool.Pool, query string, id int64) error {
	var found int64
	return pool.QueryRow(ctx, query, id).Scan(&found)
}

func hasCode(err error, code string) bool {
	e, ok := errors.AsType[*pgconn.PgError](err)
	return ok && e.Code == code
}

func (f fixture) bounded(t *testing.T) context.Context {
	t.Helper()
	if f.pool.Config().MaxConns != contenders {
		t.Fatal("wrong pool size")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

func (f fixture) deleted(t *testing.T) int64 {
	t.Helper()
	u := person()
	u.Deleted = true
	return postgresstoretest.InsertUser(t, f.pool, u)
}

func TestShouldReadLiveVersion(t *testing.T) {
	f := setup(t)
	v, err := f.store.CredentialVersion(t.Context(), f.id)
	check(t, err)
	if v != version {
		t.Errorf("got version %d", v)
	}
	for _, id := range []int64{0, f.deleted(t)} {
		if _, err := f.store.CredentialVersion(t.Context(), id); !errors.Is(err, session.ErrUserNotFound) {
			t.Errorf("missing user: %v", err)
		}
	}
}

func (f fixture) lookup(t *testing.T, email string) session.StoredUser {
	t.Helper()
	ctx := f.bounded(t)
	username := strings.ToUpper(email)
	var locked session.StoredUser
	check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
		var err error
		locked, err = tx.LockUserByIdentifier(ctx, username, email)
		if err != nil {
			return err
		}
		if !hasCode(probe(ctx, f.pool, probeUser, locked.ID), lockUnavailable) {
			t.Error("user row unlocked")
		}
		got, err := f.store.UserByIdentifier(ctx, username, email)
		if err == nil && got != locked {
			t.Error("unlocked user differs from locked user")
		}
		return err
	}))
	return locked
}

func TestShouldPreferUsername(t *testing.T) {
	f := setup(t)
	u := person()
	u.Email = strings.ToLower(f.user.Username)
	postgresstoretest.InsertUser(t, f.pool, u)
	got := f.lookup(t, u.Email)
	if got != (session.StoredUser{ID: f.id, PasswordHash: f.user.PasswordHash, EmailVerified: true, CredentialVersion: version}) {
		t.Error("incorrect username match")
	}
}

func TestShouldFindEmail(t *testing.T) {
	f := setup(t)
	u := person()
	u.EmailVerified = false
	id := postgresstoretest.InsertUser(t, f.pool, u)
	d := person()
	d.Username = u.Email
	d.Deleted = true
	postgresstoretest.InsertUser(t, f.pool, d)
	got := f.lookup(t, u.Email)
	if got.ID != id || got.EmailVerified {
		t.Error("incorrect email match")
	}
}

func TestShouldExcludeDeletedUsers(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	for _, deleted := range []bool{true, false} {
		u := person()
		u.Deleted = deleted
		var id int64
		hash := rand.Text()
		if deleted {
			id = postgresstoretest.InsertUser(t, f.pool, u)
			hash = f.seed(t, id).TokenHash
		}
		got, err := f.store.UserByIdentifier(ctx, u.Username, u.Email)
		if !errors.Is(err, session.ErrUserNotFound) || got != (session.StoredUser{}) {
			t.Errorf("user lookup = %v, want missing user", err)
		}
		check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
			_, lookup := tx.LockUserByIdentifier(ctx, u.Username, u.Email)
			owner, _, removed, err := tx.LockUserByRefreshTokenHash(ctx, hash)
			if deleted && (err != nil || owner != id || !removed) {
				t.Errorf("deleted owner = %d, deleted = %t, error = %v", owner, removed, err)
			}
			if !deleted && !errors.Is(err, session.ErrUserNotFound) {
				t.Errorf("missing owner: %v", err)
			}
			update := tx.ReplacePasswordHash(ctx, id, rand.Text())
			for _, err := range []error{lookup, update} {
				if !errors.Is(err, session.ErrUserNotFound) {
					t.Errorf("unavailable user: %v", err)
				}
			}
			return nil
		}))
	}
}

func TestShouldLockOwnerFirst(t *testing.T) {
	f := setup(t)
	ctx := f.bounded(t)
	r := f.seed(t, f.id)
	check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
		id, v, deleted, err := tx.LockUserByRefreshTokenHash(ctx, r.TokenHash)
		if err != nil {
			return err
		}
		if deleted || id != f.id || v != version || !hasCode(probe(ctx, f.pool, probeUser, id), lockUnavailable) {
			t.Error("owner lock or version missing")
		}
		if err := probe(ctx, f.pool, probeToken, r.id); err != nil {
			return err
		}
		row, err := tx.LockRefreshToken(ctx, r.TokenHash)
		if row.ID != r.id || !hasCode(probe(ctx, f.pool, probeToken, r.id), lockUnavailable) {
			t.Error("token lock missing")
		}
		return err
	}))
}

func TestShouldReportMissingToken(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
		_, err := tx.LockRefreshToken(ctx, rand.Text())
		if !errors.Is(err, session.ErrRefreshTokenNotFound) {
			t.Errorf("lookup: %v", err)
		}
		if err := tx.MarkRefreshTokenRotated(ctx, 0, 0, at); !errors.Is(err, session.ErrRefreshTokenNotFound) {
			t.Errorf("rotation: %v", err)
		}
		return nil
	}))
}

func TestShouldKeepCredentialVersion(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	hash := rand.Text()
	check(t, f.store.InTransaction(ctx, func(tx session.Tx) error { return tx.ReplacePasswordHash(ctx, f.id, hash) }))
	var got string
	var v int
	check(t, f.pool.QueryRow(ctx, readUser, f.id).Scan(&got, &v))
	if got != hash || v != version {
		t.Error("hash or version incorrect")
	}
}

func TestShouldRollbackOnError(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	abort := errors.New("abort")
	err := f.store.InTransaction(ctx, func(tx session.Tx) error {
		if _, err := tx.InsertRefreshToken(ctx, tokenFor(f.id)); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Errorf("rollback: %v", err)
	}
	f.rows(t)
}

func TestShouldReportDuplicateHash(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	r := f.seed(t, f.id)
	err := f.store.InTransaction(ctx, func(tx session.Tx) error { _, err := tx.InsertRefreshToken(ctx, r.NewRefreshToken); return err })
	if !hasCode(err, duplicateKey) {
		t.Errorf("duplicate: %v", err)
	}
	f.rows(t, r)
}

func (f fixture) revoke(t *testing.T, hash string, when time.Time, want bool) {
	t.Helper()
	ctx := t.Context()
	check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
		changed, err := tx.RevokeRefreshToken(ctx, hash, when)
		if changed != want {
			t.Errorf("changed = %t", changed)
		}
		return err
	}))
}

func (f fixture) successor(t *testing.T, prior *record, when time.Time) record {
	t.Helper()
	next := record{NewRefreshToken: prior.NewRefreshToken}
	next.TokenHash, next.IssuedAt = rand.Text(), when
	result := rotate(t.Context(), f.store, prior.TokenHash, next.TokenHash, when)
	check(t, result.err)
	next.id = result.insertedID
	prior.revoked, prior.link = &when, &next.id
	return next
}

func TestShouldRevokeOnce(t *testing.T) {
	t.Run("should lock a soft-deleted owner until revocation commits", func(t *testing.T) {
		f := setup(t)
		r := f.seed(t, f.deleted(t))
		ctx := t.Context()
		check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
			changed, err := tx.RevokeRefreshToken(ctx, r.TokenHash, at)
			if err != nil {
				return err
			}
			if !changed {
				t.Error("token was not revoked")
			}
			err = probe(ctx, f.pool, probeUser, r.UserID)
			if !hasCode(err, lockUnavailable) {
				t.Errorf("owner lock = %v, want SQLSTATE %s", err, lockUnavailable)
			}
			return nil
		}))
		r.revoked = &at
		f.rows(t, r)
	})

	t.Run("should leave another user's successor active", func(t *testing.T) {
		f := setup(t)
		first := f.seed(t, f.id)
		other := f.seed(t, postgresstoretest.InsertUser(t, f.pool, person()))
		ctx := t.Context()
		check(t, f.store.InTransaction(ctx, func(tx session.Tx) error {
			return tx.MarkRefreshTokenRotated(ctx, first.id, other.id, at)
		}))
		first.revoked, first.link = &at, &other.id
		f.revoke(t, first.TokenHash, later, false)
		f.rows(t, first, other)
	})

	t.Run("should revoke the third token through the first", func(t *testing.T) {
		f := setup(t)
		first := f.seed(t, f.id)
		second := f.successor(t, &first, at)
		third := f.successor(t, &second, later)
		when := later.Add(time.Minute)
		f.revoke(t, first.TokenHash, when, true)
		third.revoked = &when
		f.rows(t, first, second, third)
	})

	f := setup(t)
	r := f.seed(t, f.id)
	other := f.seed(t, f.id)
	f.revoke(t, r.TokenHash, at, true)
	f.revoke(t, r.TokenHash, later, false)
	f.revoke(t, rand.Text(), later, false)
	r.revoked = &at
	f.rows(t, r, other)
}

func (f fixture) bulk(ctx context.Context, id int64) error {
	return f.store.InTransaction(ctx, func(tx session.Tx) error {
		_, err := tx.RevokeUserRefreshTokens(ctx, id, later)
		return err
	})
}

func (f fixture) group(t *testing.T) (record, record, record, record) {
	t.Helper()
	other := postgresstoretest.InsertUser(t, f.pool, person())
	return f.seed(t, f.id), f.seed(t, f.id), f.seed(t, f.id), f.seed(t, other)
}

func TestShouldRevokeOnlyUserSessions(t *testing.T) {
	f := setup(t)
	a, b, c, d := f.group(t)
	f.revoke(t, c.TokenHash, at, true)
	check(t, f.bulk(t.Context(), f.id))
	a.revoked, b.revoked, c.revoked = &later, &later, &at
	f.rows(t, a, b, c, d)
	owner, err := f.store.CredentialVersion(t.Context(), f.id)
	check(t, err)
	other, err := f.store.CredentialVersion(t.Context(), d.UserID)
	check(t, err)
	if owner != version+1 || other != version {
		t.Errorf("versions = %d, %d, want %d, %d", owner, other, version+1, version)
	}
}

func TestShouldIgnoreMissingOwner(t *testing.T) {
	f := setup(t)
	r := f.seed(t, f.deleted(t))
	check(t, f.bulk(t.Context(), 0))
	check(t, f.bulk(t.Context(), r.UserID))
	r.revoked = &later
	f.rows(t, r)
}

func observe(ctx context.Context, holder pgx.Tx, done <-chan struct{}) error {
	for {
		select {
		case <-done:
			return errors.New("revocation finished before release")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var blocked bool
		if err := holder.QueryRow(ctx, waiting).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return nil
		}
	}
}

func TestShouldWaitForOwnerBeforeRevoking(t *testing.T) {
	f := setup(t)
	ctx := f.bounded(t)
	r := f.seed(t, f.id)
	holder, err := f.pool.Begin(ctx)
	check(t, err)
	defer holder.Rollback(ctx)
	var id int64
	check(t, holder.QueryRow(ctx, holdUser, f.id).Scan(&id))
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() { defer close(done); result <- f.bulk(ctx, id) }()
	observed := observe(ctx, holder, done)
	commit := holder.Commit(ctx)
	worker := <-result
	check(t, observed)
	check(t, commit)
	check(t, worker)
	r.revoked = &later
	f.rows(t, r)
}

type rotationResult struct {
	insertedID int64
	replacedBy *int64
	err        error
}

func rotate(ctx context.Context, store session.Store, hash, successor string, at time.Time) rotationResult {
	var result rotationResult
	err := store.InTransaction(ctx, func(tx session.Tx) error {
		owner, _, _, err := tx.LockUserByRefreshTokenHash(ctx, hash)
		if err != nil {
			return err
		}
		token, err := tx.LockRefreshToken(ctx, hash)
		if err != nil {
			return err
		}
		if token.UserID != owner {
			return errors.New("owner mismatch")
		}
		if token.RevokedAt != nil || token.ReplacedBy != nil {
			result.replacedBy = token.ReplacedBy
			return nil
		}
		result.insertedID, err = tx.InsertRefreshToken(ctx, session.NewRefreshToken{UserID: owner, TokenHash: successor, IssuedAt: at, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent})
		if err != nil {
			return err
		}
		return tx.MarkRefreshTokenRotated(ctx, token.ID, result.insertedID, at)
	})
	if err != nil {
		return rotationResult{err: err}
	}
	return result
}

func (f fixture) deleteChain(t *testing.T, first, next record) {
	t.Helper()
	const (
		deleteNext  = "DELETE FROM refresh_token WHERE refresh_token_id = $1;"
		deleteBoth  = "DELETE FROM refresh_token WHERE refresh_token_id IN ($1, $2);"
		deleteOwner = "DELETE FROM app_user WHERE user_id = $1;"
		foreignKey  = "23503"
	)
	ctx := t.Context()
	_, err := f.pool.Exec(ctx, deleteNext, next.id)
	if !hasCode(err, foreignKey) {
		t.Fatalf("successor delete = %v, want SQLSTATE %s", err, foreignKey)
	}
	_, err = f.pool.Exec(ctx, deleteBoth, first.id, next.id)
	check(t, err)
	f.rows(t)

	original := f.seed(t, f.id)
	f.successor(t, &original, at)
	_, err = f.pool.Exec(ctx, deleteOwner, f.id)
	check(t, err)
	f.rows(t)
}

func TestShouldRotateOnce(t *testing.T) {
	f := setup(t)
	ctx := f.bounded(t)
	r := f.seed(t, f.id)
	start := make(chan struct{})
	var ready sync.WaitGroup
	type attempt struct {
		rotationResult
		hash string
	}
	results := make(chan attempt, contenders)
	ready.Add(contenders)
	for range contenders {
		go func() {
			hash := rand.Text()
			ready.Done()
			<-start
			results <- attempt{rotate(ctx, f.store, r.TokenHash, hash, at), hash}
		}()
	}
	ready.Wait()
	close(start)
	winner, loser := <-results, <-results
	check(t, winner.err)
	check(t, loser.err)
	if winner.insertedID == 0 {
		winner, loser = loser, winner
	}
	if winner.insertedID <= 0 || winner.replacedBy != nil || loser.insertedID != 0 || !same(loser.replacedBy, &winner.insertedID) {
		t.Fatal("expected one linked rotation")
	}
	next := record{NewRefreshToken: r.NewRefreshToken, id: winner.insertedID}
	next.TokenHash, next.IssuedAt = winner.hash, at
	r.revoked, r.link = &at, &next.id
	f.rows(t, r, next)
	err := f.store.InTransaction(ctx, func(tx session.Tx) error { return tx.MarkRefreshTokenRotated(ctx, r.id, next.id, later) })
	if !errors.Is(err, session.ErrRefreshTokenNotFound) {
		t.Errorf("second rotation: %v", err)
	}
	f.rows(t, r, next)
	f.deleteChain(t, r, next)
}
