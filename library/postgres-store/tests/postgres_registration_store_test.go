package postgresstoretests

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
	"github.com/dahl-jar/go-auth/library/registration"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	attemptLimit = 3
	longName     = 51
)

type (
	registry struct {
		ctx    context.Context
		pool   *pgxpool.Pool
		store  verification.Store
		now    time.Time
		sealer *opaquetoken.Sealer
	}
	account struct {
		name, email, hash         string
		created                   time.Time
		verified, deleted, notice *time.Time
		version                   int
	}
	link struct {
		email           string
		issued, expires time.Time
		attempts        int
	}
	rowReader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
)

func newRegistry(t *testing.T) registry {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	t.Cleanup(cancel)
	key := make([]byte, opaquetoken.SealKeyBytes)
	_, err := rand.Read(key)
	check(t, err)
	sealer, err := opaquetoken.NewSealer([][]byte{key})
	check(t, err)
	return registry{ctx, pool, postgresstore.NewRegistrationStore(pool), mocks.RegistrationTime(), sealer}
}

func verifiedAccount() account {
	at := mocks.RegistrationTime()
	return account{name: mocks.RegistrationUser, email: mocks.RegistrationEmail, hash: mocks.FirstHash, created: at, verified: &at}
}

func (r registry) seed(t *testing.T, db rowReader, u account) int64 {
	t.Helper()
	var id int64
	row := db.QueryRow(r.ctx, mocks.SeedRegistrationUser, u.name, u.email, u.hash, u.created, u.verified, u.deleted, u.notice, u.version)
	err := row.Scan(&id)
	check(t, err)
	return id
}

func (r registry) read(id int64) (account, error) {
	var u account
	row := r.pool.QueryRow(r.ctx, mocks.ReadRegistrationUser, id)
	err := row.Scan(&u.name, &u.email, &u.hash, &u.created, &u.verified, &u.deleted, &u.notice, &u.version)
	return u, err
}

func (r registry) requireUser(t *testing.T, id int64, w account) {
	t.Helper()
	u, err := r.read(id)
	check(t, err)
	if u.name != w.name || u.email != w.email || u.hash != w.hash || !u.created.Equal(w.created) || u.version != w.version {
		t.Fatal("unexpected account credentials or creation time")
	}
	if !sameTime(u.verified, w.verified) || !sameTime(u.deleted, w.deleted) || !sameTime(u.notice, w.notice) {
		t.Fatal("unexpected account timestamps")
	}
}

func (r registry) absent(t *testing.T) {
	t.Helper()
	var exists bool
	row := r.pool.QueryRow(r.ctx, mocks.HasRegistrationUser, mocks.RegistrationEmail)
	err := row.Scan(&exists)
	check(t, err)
	if exists {
		t.Fatal("unexpected registration account")
	}
}

func missingEmail(ctx context.Context, tx registration.Tx, email string) error {
	u, err := tx.LockEmail(ctx, email)
	if u != nil {
		return errors.New("unexpected email owner")
	}
	return err
}

func (r registry) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	_, err := r.pool.Exec(r.ctx, q, args...)
	check(t, err)
}

func (r registry) blocker(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := r.pool.Begin(r.ctx)
	check(t, err)
	return tx
}

func requireConnections(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mocks.LockDeadline)
	defer cancel()
	for range mocks.Contenders {
		conn, err := pool.Acquire(ctx)
		check(t, err)
		defer conn.Release()
	}
}

func waitForWriter(ctx context.Context, tx pgx.Tx, kind string, count int, done <-chan struct{}) error {
	for {
		select {
		case <-done:
			return errors.New("writer ended before blocking")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		var waiting bool
		row := tx.QueryRow(ctx, mocks.WaitingRegistrationWriter, kind, count)
		err := row.Scan(&waiting)
		if err != nil || waiting {
			return err
		}
	}
}

func (r registry) writer(t *testing.T, a pgx.Tx, kind string, count int, work func(context.Context, registration.Tx) error) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	result := make(chan error, 1)
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		result <- r.store.InTransaction(ctx, func(tx registration.Tx) error { return work(ctx, tx) })
	}()
	err := waitForWriter(ctx, a, kind, count, done)
	check(t, err)
	return func() error {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (r registry) limitWait(t *testing.T) {
	t.Helper()
	conn, err := r.pool.Acquire(r.ctx)
	check(t, err)
	defer conn.Release()
	_, err = conn.Exec(r.ctx, mocks.LimitRegistrationWait)
	check(t, err)
}

func TestShouldSerializeAbsentEmails(t *testing.T) {
	for _, tc := range []struct {
		name, email string
		blocked     bool
	}{
		{"should block the same email", mocks.RegistrationEmail, true},
		{"should allow another email", mocks.OtherEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			stop := errors.New("rollback email lock")
			err := r.store.InTransaction(r.ctx, func(a registration.Tx) error {
				if err := missingEmail(r.ctx, a, mocks.RegistrationEmail); err != nil {
					return err
				}
				r.limitWait(t)
				second := r.store.InTransaction(r.ctx, func(b registration.Tx) error {
					return missingEmail(r.ctx, b, tc.email)
				})
				if tc.blocked {
					if !hasCode(second, mocks.LockUnavailable) {
						t.Fatal("expected email lock timeout")
					}
				} else {
					check(t, second)
				}
				return stop
			})
			if !errors.Is(err, stop) {
				t.Fatal("expected callback rollback")
			}
			r.absent(t)
		})
	}
}

func TestShouldSeeCommittedOwner(t *testing.T) {
	r := newRegistry(t)
	cfg := r.pool.Config()
	conn, err := pgx.ConnectConfig(r.ctx, cfg.ConnConfig)
	check(t, err)
	defer func() { check(t, conn.Close(r.ctx)) }()
	a, err := conn.Begin(r.ctx)
	check(t, err)
	defer rollback(t, r.ctx, a)
	_, err = a.Exec(r.ctx, mocks.HoldRegistrationEmail, mocks.RegistrationEmail)
	check(t, err)
	var owners [2]*registration.StoredUser
	var joins [2]func() error
	for i := range joins {
		joins[i] = r.writer(t, a, mocks.Advisory, i+1, func(ctx context.Context, tx registration.Tx) error {
			owner, err := tx.LockEmail(ctx, mocks.RegistrationEmail)
			owners[i] = owner
			return err
		})
	}
	id := r.seed(t, a, verifiedAccount())
	err = a.Commit(r.ctx)
	check(t, err)
	for i, join := range joins {
		err = join()
		check(t, err)
		if owners[i] == nil || owners[i].ID != id || owners[i].Deleted {
			t.Fatalf("writer %d missed committed owner", i)
		}
	}
}

func TestShouldReservePublicNames(t *testing.T) {
	for _, state := range []string{"active", "deleted", "unverified"} {
		t.Run("should reserve the name when the user is "+state, func(t *testing.T) {
			r := newRegistry(t)
			u := verifiedAccount()
			switch state {
			case "deleted":
				u.deleted = new(r.now.Add(mocks.LinkInterval))
			case "unverified":
				u.verified = nil
			}
			id := r.seed(t, r.pool, u)
			err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
				if _, err := r.lockedOwner(tx, u.email, id); err != nil {
					return err
				}
				r.limitWait(t)
				taken, err := r.store.UsernameTaken(r.ctx, strings.ToUpper(u.name))
				check(t, err)
				freeTaken, err := r.store.UsernameTaken(r.ctx, "freeName")
				check(t, err)
				if !taken || freeTaken {
					t.Fatal("unexpected username reservation")
				}
				return nil
			})
			check(t, err)
		})
	}
}

func rejectedCalls(t *testing.T, ctx context.Context, store verification.Store) []error {
	t.Helper()
	calls := 0
	v, markErr := store.MarkAttempt(ctx, mocks.FirstDigest, attemptLimit)
	taken, readErr := store.UsernameTaken(ctx, mocks.RegistrationUser)
	workErr := store.InTransaction(ctx, func(registration.Tx) error { calls++; return nil })
	count, purgeErr := store.DeleteExpiredVerifications(ctx, mocks.RegistrationTime(), 1)
	if v != nil || taken || calls != 0 || count != 0 {
		t.Fatal("failed store returned data or ran work")
	}
	return []error{markErr, readErr, workErr, purgeErr}
}

func TestShouldRejectUninitializedRegistrationStore(t *testing.T) {
	for _, store := range []*postgresstore.RegistrationStore{nil, {}, postgresstore.NewRegistrationStore(nil)} {
		for _, ctx := range []context.Context{t.Context(), canceled(t.Context())} {
			for _, err := range rejectedCalls(t, ctx, store) {
				if err == nil || err.Error() != "postgresstore: uninitialized store" {
					t.Fatalf("unexpected guard error: %v", err)
				}
			}
		}
	}
}

func (r registry) pendingLink(t *testing.T) (link, postgresstoretest.OutboxRow) {
	t.Helper()
	v := issuedLink(mocks.RegistrationEmail, r.now)
	r.addLink(t, mocks.FirstDigest, v)
	return v, r.queue(t, outbox.KindEmailVerification, v.email, false)
}

func TestShouldMapConcurrentClaims(t *testing.T) {
	r := newRegistry(t)
	v, mail := r.pendingLink(t)
	a := r.blocker(t)
	defer rollback(t, r.ctx, a)
	u := verifiedAccount()
	u.name, u.email = mocks.OtherUser, mocks.OtherEmail
	r.seed(t, a, u)
	join := r.writer(t, a, "transactionid", 1, func(ctx context.Context, tx registration.Tx) error {
		if err := missingEmail(ctx, tx, v.email); err != nil {
			return err
		}
		locked, err := tx.LockVerification(ctx, mocks.FirstDigest)
		if err != nil {
			return err
		}
		if locked == nil || locked.Email != v.email {
			return errors.New("missing verification")
		}
		_, err = tx.CreateUser(ctx, strings.ToUpper(u.name), v.email, u.hash, r.now)
		return err
	})
	err := a.Commit(r.ctx)
	check(t, err)
	err = join()
	if !errors.Is(err, registration.ErrUsernameTaken) {
		t.Fatalf("unexpected claim result: %v", err)
	}
	r.requireLink(t, mocks.FirstDigest, v)
	r.oneMessage(t, mail)
	r.absent(t)
}

func TestShouldPreserveEmailConflicts(t *testing.T) {
	for _, tc := range []struct {
		name, username, email string
		conflict              bool
	}{
		{"should reject a duplicate email as an invalid token", mocks.OtherUser, mocks.RegistrationEmail, true},
		{"should preserve the length error for a long username", strings.Repeat("a", longName), mocks.OtherEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			u := verifiedAccount()
			original := r.seed(t, r.pool, u)
			var id int64
			err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
				var createErr error
				id, createErr = tx.CreateUser(r.ctx, tc.username, tc.email, u.hash, r.now)
				return createErr
			})
			if id != 0 {
				t.Fatal("failed insert returned a user ID")
			}
			if tc.conflict {
				if !errors.Is(err, registration.ErrInvalidToken) {
					t.Fatalf("unexpected email conflict: %v", err)
				}
			} else if !hasCode(err, mocks.ValueTooLong) {
				t.Fatalf("unexpected length error: %v", err)
			}
			r.requireUser(t, original, u)
		})
	}
}

func issuedLink(email string, at time.Time) link {
	return link{email: email, issued: at, expires: at.Add(mocks.LinkLifetime)}
}

func (r registry) addLink(t *testing.T, digest string, v link) {
	t.Helper()
	r.exec(t, mocks.SeedVerificationToken, v.email, digest, v.issued, v.expires)
}

func (r registry) readLink(digest string) (link, error) {
	var v link
	row := r.pool.QueryRow(r.ctx, mocks.ReadVerificationToken, digest)
	err := row.Scan(&v.email, &v.issued, &v.expires, &v.attempts)
	return v, err
}

func (r registry) requireLink(t *testing.T, digest string, w link) {
	t.Helper()
	v, err := r.readLink(digest)
	check(t, err)
	if v.email != w.email || !v.issued.Equal(w.issued) || !v.expires.Equal(w.expires) || v.attempts != w.attempts {
		t.Fatal("unexpected verification state")
	}
}

func (r registry) noLink(t *testing.T, digest string) {
	t.Helper()
	_, err := r.readLink(digest)
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("expected no verification token")
	}
}

func registrationMessage(row postgresstoretest.OutboxRow) outbox.Message {
	return outbox.Message{Kind: row.Kind, Recipient: row.Recipient, ExpiresAt: row.ExpiresAt}
}

func (r registry) mail(kind, email string) postgresstoretest.OutboxRow {
	row := postgresstoretest.OutboxRow{Kind: kind, Recipient: email, CreatedAt: r.now, NextAttemptAt: r.now, ExpiresAt: r.now.Add(mocks.LinkLifetime)}
	if kind == outbox.KindEmailVerification {
		message := registrationMessage(row)
		row.SealedToken = r.sealer.Seal(mocks.RawLink, message.TokenBinding())
	}
	return row
}

func (r registry) queue(t *testing.T, kind, email string, leased bool) postgresstoretest.OutboxRow {
	t.Helper()
	row := r.mail(kind, email)
	if leased {
		row.AttemptCount = 1
		row.NextAttemptAt = r.now.Add(mocks.LinkInterval)
	}
	row.ID = postgresstoretest.InsertOutboxRow(t, r.pool, row)
	return row
}

func (r registry) oneMessage(t *testing.T, want postgresstoretest.OutboxRow) {
	t.Helper()
	rows := postgresstoretest.ReadOutboxRows(t, r.pool)
	if len(rows) != 1 {
		t.Fatalf("got %d messages, want one", len(rows))
	}
	got := rows[0]
	if got.ID <= 0 || (want.ID != 0 && got.ID != want.ID) || got.Kind != want.Kind || got.Recipient != want.Recipient || got.AttemptCount != 0 || !sameTimes(got, want) {
		t.Fatal("unexpected registration message")
	}
	r.checkPayload(t, got, want)
}

func (r registry) checkPayload(t *testing.T, got, want postgresstoretest.OutboxRow) {
	t.Helper()
	if (got.SealedToken == nil) != (want.SealedToken == nil) || !bytes.Equal(got.SealedToken, want.SealedToken) {
		t.Fatal("unexpected sealed token")
	}
	if got.Kind != outbox.KindEmailVerification {
		return
	}
	message := registrationMessage(got)
	raw, err := r.sealer.Open(got.SealedToken, message.TokenBinding())
	check(t, err)
	if raw != mocks.RawLink {
		t.Fatal("unexpected verification link")
	}
}

func (r registry) insert(ctx context.Context, tx registration.Tx) error {
	if err := missingEmail(ctx, tx, mocks.RegistrationEmail); err != nil {
		return err
	}
	return tx.InsertVerification(ctx, mocks.RegistrationEmail, mocks.FirstDigest, r.now, r.now.Add(mocks.LinkLifetime))
}

func (r registry) register(tx registration.Tx, sealed []byte) error {
	if err := r.insert(r.ctx, tx); err != nil {
		return err
	}
	message := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: mocks.RegistrationEmail, ExpiresAt: r.now.Add(mocks.LinkLifetime)}
	return tx.Enqueue(r.ctx, message, sealed, r.now)
}

func (r registry) create(tx registration.Tx) (int64, error) {
	if err := missingEmail(r.ctx, tx, mocks.RegistrationEmail); err != nil {
		return 0, err
	}
	v, err := tx.LockVerification(r.ctx, mocks.FirstDigest)
	if err != nil {
		return 0, err
	}
	if v == nil || v.Email != mocks.RegistrationEmail {
		return 0, errors.New("missing verification")
	}
	return tx.CreateUser(r.ctx, mocks.RegistrationUser, v.Email, mocks.FirstHash, r.now)
}

func TestShouldCommitRegistration(t *testing.T) {
	r := newRegistry(t)
	want := r.mail(outbox.KindEmailVerification, mocks.RegistrationEmail)
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error { return r.register(tx, want.SealedToken) })
	check(t, err)
	r.requireLink(t, mocks.FirstDigest, issuedLink(want.Recipient, r.now))
	r.oneMessage(t, want)
	r.absent(t)
}

func (r registry) locked(t *testing.T, query string, key any) {
	t.Helper()
	_, err := r.pool.Exec(r.ctx, query, key)
	if !hasCode(err, mocks.LockUnavailable) {
		t.Fatal("expected row lock")
	}
}

func (r registry) lockedOwner(tx registration.Tx, email string, id int64) (*registration.StoredUser, error) {
	owner, err := tx.LockEmail(r.ctx, email)
	if err != nil {
		return nil, err
	}
	if owner == nil || owner.ID != id {
		return nil, errors.New("missing locked owner")
	}
	return owner, nil
}

func TestShouldLockDeletedOwners(t *testing.T) {
	r := newRegistry(t)
	u := verifiedAccount()
	u.deleted = new(r.now.Add(mocks.LinkInterval))
	u.notice = &r.now
	id := r.seed(t, r.pool, u)
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		owner, err := r.lockedOwner(tx, u.email, id)
		if err != nil {
			return err
		}
		if !owner.Deleted || owner.NoticeAt == nil || !utc(*owner.NoticeAt, r.now) {
			return errors.New("unexpected deleted owner")
		}
		r.locked(t, mocks.ProbeUser, id)
		return nil
	})
	check(t, err)
}

func TestShouldRecordNotice(t *testing.T) {
	r := newRegistry(t)
	u := verifiedAccount()
	id := r.seed(t, r.pool, u)
	at := r.now.Add(mocks.LinkInterval)
	want := r.mail(outbox.KindSignupAttempt, u.email)
	want.CreatedAt, want.NextAttemptAt, want.ExpiresAt = at, at, at.Add(mocks.LinkLifetime)
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		if _, err := r.lockedOwner(tx, u.email, id); err != nil {
			return err
		}
		if err := tx.MarkNotice(r.ctx, id, at); err != nil {
			return err
		}
		return tx.Enqueue(r.ctx, registrationMessage(want), nil, at)
	})
	check(t, err)
	u.notice = &at
	r.requireUser(t, id, u)
	r.oneMessage(t, want)
}

func (r registry) addVerification(digest string, v link) error {
	return r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		if err := missingEmail(r.ctx, tx, v.email); err != nil {
			return err
		}
		return tx.InsertVerification(r.ctx, v.email, digest, v.issued, v.expires)
	})
}

func TestShouldKeepBothLinks(t *testing.T) {
	r := newRegistry(t)
	first := issuedLink(mocks.RegistrationEmail, r.now)
	r.addLink(t, mocks.FirstDigest, first)
	mail := r.queue(t, outbox.KindEmailVerification, first.email, false)
	next := issuedLink(first.email, r.now.Add(mocks.LinkInterval))
	err := r.addVerification(mocks.NextDigest, next)
	check(t, err)
	r.requireLink(t, mocks.FirstDigest, first)
	r.requireLink(t, mocks.NextDigest, next)
	r.oneMessage(t, mail)
}

func requireConstraint(t *testing.T, err error, name string) {
	t.Helper()
	pg, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || pg.Code != mocks.CheckViolation || pg.ConstraintName != name {
		t.Fatalf("expected violation of %s, got %v", name, err)
	}
}

func TestShouldRejectInvalidLinks(t *testing.T) {
	t.Run("should reject a link that expires at issuance", func(t *testing.T) {
		r := newRegistry(t)
		v := issuedLink(mocks.RegistrationEmail, r.now)
		v.expires = v.issued
		err := r.addVerification(mocks.FirstDigest, v)
		requireConstraint(t, err, mocks.IntervalCheck)
		r.noLink(t, mocks.FirstDigest)
	})
	t.Run("should reject a duplicate digest", func(t *testing.T) {
		r := newRegistry(t)
		first := issuedLink(mocks.RegistrationEmail, r.now)
		r.addLink(t, mocks.FirstDigest, first)
		err := r.addVerification(mocks.FirstDigest, issuedLink(mocks.OtherEmail, r.now))
		if !hasCode(err, mocks.DuplicateKey) {
			t.Fatalf("unexpected duplicate result: %v", err)
		}
		r.requireLink(t, mocks.FirstDigest, first)
	})
}

func TestShouldRollbackRejectedMail(t *testing.T) {
	const rejectMail = "reject_registration_mail"
	for _, constraint := range []string{rejectMail, mocks.SealedCheck} {
		t.Run("should roll back registration when mail violates "+constraint, func(t *testing.T) {
			r := newRegistry(t)
			sealed := []byte{}
			if constraint == rejectMail {
				r.exec(t, mocks.RejectRegistrationMail)
				sealed = r.mail(outbox.KindEmailVerification, mocks.RegistrationEmail).SealedToken
			}
			err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error { return r.register(tx, sealed) })
			requireConstraint(t, err, constraint)
			r.noLink(t, mocks.FirstDigest)
			mailbox{pool: r.pool}.rows(t)
			r.absent(t)
		})
	}
}

func (r registry) mark(t *testing.T, count int) {
	t.Helper()
	for range count {
		v, err := r.store.MarkAttempt(r.ctx, mocks.FirstDigest, attemptLimit)
		check(t, err)
		if v == nil {
			t.Fatal("missing attempt")
		}
	}
}

func requireVerification(t *testing.T, got *registration.StoredVerification, want link) {
	t.Helper()
	if got == nil || got.Email != want.email || !utc(got.ExpiresAt, want.expires) || got.Attempts != want.attempts {
		t.Fatalf("unexpected verification: %+v", got)
	}
}

func TestShouldLockVerificationState(t *testing.T) {
	for _, digest := range []string{mocks.FirstDigest, mocks.UnknownDigest} {
		t.Run("should lock only a matching link for digest "+digest, func(t *testing.T) {
			r := newRegistry(t)
			v := issuedLink(mocks.RegistrationEmail, r.now)
			r.addLink(t, mocks.FirstDigest, v)
			r.mark(t, 2)
			v.attempts = 2
			err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
				if err := missingEmail(r.ctx, tx, v.email); err != nil {
					return err
				}
				got, err := tx.LockVerification(r.ctx, digest)
				if err != nil {
					return err
				}
				if digest == mocks.UnknownDigest {
					if got != nil {
						return errors.New("unknown digest returned a link")
					}
					return nil
				}
				requireVerification(t, got, v)
				r.locked(t, mocks.ProbeVerificationToken, digest)
				return nil
			})
			check(t, err)
		})
	}
}

func TestShouldRecheckDigestAfterWaiting(t *testing.T) {
	r := newRegistry(t)
	r.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, r.now))
	a := r.blocker(t)
	defer rollback(t, r.ctx, a)
	_, err := a.Exec(r.ctx, mocks.HoldRegistrationEmail, mocks.RegistrationEmail)
	check(t, err)
	join := r.writer(t, a, mocks.Advisory, 1, func(ctx context.Context, tx registration.Tx) error {
		if err := missingEmail(ctx, tx, mocks.RegistrationEmail); err != nil {
			return err
		}
		v, err := tx.LockVerification(ctx, mocks.FirstDigest)
		if v != nil {
			return errors.New("deleted digest remained visible")
		}
		return err
	})
	_, err = a.Exec(r.ctx, mocks.DeleteVerificationToken, mocks.FirstDigest)
	check(t, err)
	err = a.Commit(r.ctx)
	check(t, err)
	err = join()
	check(t, err)
}

func (r registry) createAccount() (int64, error) {
	var id int64
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		var createErr error
		id, createErr = r.create(tx)
		return createErr
	})
	return id, err
}

func TestShouldCreateVerifiedUser(t *testing.T) {
	r := newRegistry(t)
	r.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, r.now))
	id, err := r.createAccount()
	check(t, err)
	if id <= 0 {
		t.Fatal("missing generated user ID")
	}
	r.requireUser(t, id, verifiedAccount())
}

func TestShouldClearVerificationMail(t *testing.T) {
	r := newRegistry(t)
	r.now = postgresstoretest.DatabaseNow(t, r.pool)
	other := issuedLink(mocks.OtherEmail, r.now)
	r.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, r.now))
	r.addLink(t, mocks.NextDigest, issuedLink(mocks.RegistrationEmail, r.now.Add(mocks.LinkInterval)))
	r.addLink(t, mocks.OtherDigest, other)
	r.queue(t, outbox.KindEmailVerification, mocks.RegistrationEmail, false)
	r.queue(t, outbox.KindEmailVerification, mocks.RegistrationEmail, true)
	notice := r.queue(t, outbox.KindSignupAttempt, mocks.RegistrationEmail, false)
	mail := r.queue(t, outbox.KindEmailVerification, other.email, false)
	_, err := r.createAccount()
	check(t, err)
	r.noLink(t, mocks.FirstDigest)
	r.noLink(t, mocks.NextDigest)
	r.requireLink(t, mocks.OtherDigest, other)
	mailbox{pool: r.pool}.rows(t, notice, mail)
}

func requireMissing(t *testing.T, err error) {
	t.Helper()
	_, driver := errors.AsType[*pgconn.PgError](err)
	if err == nil || err.Error() != "registration: locked row missing" || driver || errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("expected locked row missing without driver error")
	}
}

func TestShouldRejectMissingWrites(t *testing.T) {
	r := newRegistry(t)
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		return tx.MarkNotice(r.ctx, mocks.MissingID, r.now)
	})
	requireMissing(t, err)
}

func interrupted(ctx context.Context, store verification.Store, work func(registration.Tx) error) (panicked any, err error) {
	defer func() { panicked = recover() }()
	return nil, store.InTransaction(ctx, work)
}

func TestShouldRollbackInterruptedWork(t *testing.T) {
	stop := errors.New("stop registration")
	for _, tc := range []struct {
		name   string
		want   error
		panics bool
	}{
		{"should roll back a callback error", stop, false},
		{"should roll back before propagating panic", stop, true},
		{"should roll back on cancellation", context.Canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			ctx, cancel := context.WithCancel(r.ctx)
			defer cancel()
			inserted := false

			value, err := interrupted(ctx, r.store, func(tx registration.Tx) error {
				if err := r.insert(ctx, tx); err != nil {
					return err
				}
				inserted = true
				if tc.panics {
					panic(stop)
				}
				if errors.Is(tc.want, context.Canceled) {
					cancel()
					return nil
				}
				return stop
			})

			if !inserted {
				t.Fatal("callback did not insert")
			}
			if tc.panics {
				cause, ok := value.(error)
				if !ok || !errors.Is(cause, stop) {
					t.Fatal("missing callback panic")
				}
			} else if value != nil || !errors.Is(err, tc.want) {
				t.Fatal("unexpected interruption")
			}
			r.noLink(t, mocks.FirstDigest)
			r.absent(t)
			requireConnections(t, r.pool)
		})
	}
}

func TestShouldSkipCanceledWork(t *testing.T) {
	r := newRegistry(t)
	for _, err := range rejectedCalls(t, canceled(r.ctx), r.store) {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	}
	r.pool.Close()
	_, closed := r.pool.Acquire(r.ctx)
	if closed == nil {
		t.Fatal("closed pool accepted a connection")
	}
	for _, err := range rejectedCalls(t, r.ctx, r.store) {
		if !errors.Is(err, closed) {
			t.Fatalf("expected closed pool error, got %v", err)
		}
	}
}

func TestShouldReportFailedCommit(t *testing.T) {
	r := newRegistry(t)
	var duplicate error
	err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
		if err := r.insert(r.ctx, tx); err != nil {
			return err
		}
		duplicate = tx.InsertVerification(r.ctx, mocks.RegistrationEmail, mocks.FirstDigest, r.now, r.now.Add(mocks.LinkLifetime))
		return nil
	})
	if !hasCode(duplicate, mocks.DuplicateKey) || !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatalf("insert: %v, commit: %v", duplicate, err)
	}
	r.noLink(t, mocks.FirstDigest)
}

func (r registry) purge(limit int) (int64, error) {
	return r.store.DeleteExpiredVerifications(r.ctx, r.now, limit)
}

func (r registry) requirePurge(t *testing.T, want int64) {
	t.Helper()
	count, err := r.purge(2)
	check(t, err)
	if count != want {
		t.Fatalf("deleted %d links, want %d", count, want)
	}
}

func TestShouldLimitPurge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		locked bool
	}{{"should purge the oldest links first", false}, {"should skip locked links", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			digests := []string{mocks.FirstDigest, mocks.NextDigest, mocks.ThirdDigest}
			links := make([]link, len(digests))
			for i, digest := range digests {
				expiry := r.now.Add(-time.Duration(len(digests)-i) * mocks.LinkInterval)
				links[i] = issuedLink(mocks.RegistrationEmail, expiry.Add(-mocks.LinkLifetime))
				r.addLink(t, digest, links[i])
			}
			if !tc.locked {
				r.requirePurge(t, 2)
				r.noLink(t, mocks.FirstDigest)
				r.noLink(t, mocks.NextDigest)
				r.requireLink(t, mocks.ThirdDigest, links[len(links)-1])
				return
			}
			a := r.blocker(t)
			defer rollback(t, r.ctx, a)
			_, err := a.Exec(r.ctx, mocks.ProbeVerificationToken, mocks.FirstDigest)
			check(t, err)
			r.limitWait(t)
			r.requirePurge(t, 2)
			r.noLink(t, mocks.NextDigest)
			r.noLink(t, mocks.ThirdDigest)
			r.requireLink(t, mocks.FirstDigest, links[0])
			err = a.Rollback(r.ctx)
			check(t, err)
			r.requirePurge(t, 1)
			r.noLink(t, mocks.FirstDigest)
		})
	}
}

func TestShouldRespectExpiration(t *testing.T) {
	t.Run("should purge links that expire at the cutoff", func(t *testing.T) {
		r := newRegistry(t)
		start := r.now.Add(-mocks.LinkLifetime)
		next := issuedLink(mocks.RegistrationEmail, start.Add(time.Microsecond))
		r.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, start))
		r.addLink(t, mocks.NextDigest, next)
		r.requirePurge(t, 1)
		r.noLink(t, mocks.FirstDigest)
		r.requireLink(t, mocks.NextDigest, next)
	})
	t.Run("should purge nothing when no links exist", func(t *testing.T) {
		r := newRegistry(t)
		r.requirePurge(t, 0)
	})
}

func TestShouldRollbackBlockedCreation(t *testing.T) {
	r := newRegistry(t)
	v, mail := r.pendingLink(t)
	r.exec(t, mocks.BlockRegistrationMailDelete)
	r.exec(t, mocks.RetainRegistrationMail, mail.ID)
	id, err := r.createAccount()
	if id != 0 || !hasCode(err, mocks.ForeignKey) {
		t.Fatalf("blocked creation returned %d, %v", id, err)
	}
	r.absent(t)
	r.requireLink(t, mocks.FirstDigest, v)
	r.oneMessage(t, mail)
}

func TestShouldMarkAttempts(t *testing.T) {
	const (
		higherLimit = attemptLimit
		stopped     = higherLimit + 1
		lowerLimit  = 1
	)
	for _, tc := range []struct {
		name                                    string
		prior, want, limit                      int
		expired, unknown, owner, deleted, other bool
	}{
		{name: "should count the first attempt above the limit", prior: attemptLimit, want: stopped},
		{name: "should stop counting after the limit is exceeded", prior: stopped, want: stopped},
		{name: "should preserve the count above a higher limit", prior: stopped, want: stopped, limit: lowerLimit},
		{name: "should record the first attempt", want: 1},
		{name: "should count an attempt on an expired link", expired: true, want: 1},
		{name: "should return no link for an unknown digest", unknown: true},
		{name: "should return no link for a verified owner", owner: true},
		{name: "should return no link for a deleted owner", owner: true, deleted: true},
		{name: "should count attempts only on the matching link", prior: 1, want: 2, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			if tc.owner {
				u := verifiedAccount()
				if tc.deleted {
					u.deleted = new(r.now.Add(mocks.LinkInterval))
				}
				r.seed(t, r.pool, u)
			}
			at := r.now
			if tc.expired {
				at = at.Add(-mocks.LinkLifetime - mocks.LinkInterval)
			}
			v := issuedLink(mocks.RegistrationEmail, at)
			r.addLink(t, mocks.FirstDigest, v)
			if tc.other {
				r.addLink(t, mocks.NextDigest, v)
			}
			r.mark(t, tc.prior)
			digest := mocks.FirstDigest
			if tc.unknown {
				digest = mocks.UnknownDigest
			}
			limit := cmp.Or(tc.limit, higherLimit)
			got, err := r.store.MarkAttempt(r.ctx, digest, limit)
			check(t, err)
			if tc.unknown || tc.owner {
				if got != nil {
					t.Fatal("unexpected verification for ineligible digest")
				}
			} else {
				v.attempts = tc.want
				requireVerification(t, got, v)
			}
			r.requireLink(t, mocks.FirstDigest, v)
			if tc.other {
				r.requireLink(t, mocks.NextDigest, issuedLink(v.email, at))
			}
		})
	}
}

func TestShouldReadLatestVerification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
	}{{"should return no date when only another email has links", false}, {"should return the latest date for the email", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			latest := r.now.Add(mocks.LinkInterval)
			r.addLink(t, mocks.OtherDigest, issuedLink(mocks.OtherEmail, latest.Add(mocks.LinkInterval)))
			if tc.present {
				r.addLink(t, mocks.NextDigest, issuedLink(mocks.RegistrationEmail, latest))
				r.addLink(t, mocks.FirstDigest, issuedLink(mocks.RegistrationEmail, r.now))
			}
			var got *time.Time
			err := r.store.InTransaction(r.ctx, func(tx registration.Tx) error {
				if err := missingEmail(r.ctx, tx, mocks.RegistrationEmail); err != nil {
					return err
				}
				var readErr error
				got, readErr = tx.LastVerificationAt(r.ctx, mocks.RegistrationEmail)
				return readErr
			})
			check(t, err)
			if tc.present {
				if got == nil || !utc(*got, latest) {
					t.Fatalf("unexpected latest issue time: %v", got)
				}
			} else if got != nil {
				t.Fatal("another email supplied an issue time")
			}
		})
	}
}
