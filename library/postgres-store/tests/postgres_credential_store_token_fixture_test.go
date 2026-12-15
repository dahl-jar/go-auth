package postgresstoretests

import (
	"cmp"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

type resetRow struct {
	digest          string
	userID          int64
	issued, expires time.Time
	attempts        int
}

func (fixture credentialFixture) firstLink() resetRow {
	now := fixture.accounts.now
	return resetRow{digest: mocks.FirstDigest, userID: fixture.userID, issued: now, expires: now.Add(mocks.ResetLifetime)}
}

func (fixture credentialFixture) links() (resetRow, resetRow, resetRow) {
	const priorAge = 20 * time.Minute
	first := fixture.firstLink()
	prior := first
	prior.digest = mocks.NextDigest
	prior.issued = first.issued.Add(-priorAge)
	prior.expires = first.expires.Add(-priorAge)
	foreign := first
	foreign.digest = mocks.OtherDigest
	foreign.userID = fixture.otherID
	foreign.issued = first.issued.Add(time.Minute)
	foreign.expires = first.expires.Add(time.Minute)
	return first, prior, foreign
}

func (link resetRow) insert(ctx context.Context, transaction credentials.Tx) error {
	return transaction.InsertResetToken(ctx, link.userID, link.digest, link.issued, link.expires)
}

func (fixture credentialFixture) seedLinks(t *testing.T, links ...resetRow) {
	t.Helper()
	for _, link := range links {
		fixture.accounts.execute(t, mocks.SeedResetToken, link.digest, link.userID, link.issued, link.expires, link.attempts)
	}
}

func (fixture credentialFixture) wantLinks(t *testing.T, expected ...resetRow) {
	t.Helper()
	slices.SortFunc(expected, func(left, right resetRow) int { return cmp.Compare(left.digest, right.digest) })
	rows, err := fixture.accounts.pool.Query(t.Context(), mocks.ReadResetTokens)
	check(t, err)
	defer rows.Close()
	position := 0
	for rows.Next() {
		var actual resetRow
		check(t, rows.Scan(&actual.digest, &actual.userID, &actual.issued, &actual.expires, &actual.attempts))
		if position >= len(expected) {
			t.Fatalf("unexpected link %s", actual.digest)
		}
		want := expected[position]
		if actual.digest != want.digest || actual.userID != want.userID || actual.attempts != want.attempts || !actual.issued.Equal(want.issued) || !actual.expires.Equal(want.expires) {
			t.Fatalf("got link %+v, want %+v", actual, want)
		}
		position++
	}
	check(t, rows.Err())
	if position != len(expected) {
		t.Fatalf("got %d links, want %d", position, len(expected))
	}
}

func wantReset(t *testing.T, token *credentials.StoredResetToken, expected resetRow) {
	t.Helper()
	if token == nil || token.UserID != expected.userID || !utc(token.ExpiresAt, expected.expires) || token.Attempts != expected.attempts {
		t.Fatalf("got reset %+v, want %+v", token, expected)
	}
}

func (fixture credentialFixture) purgeLinks(t *testing.T, ctx context.Context, limited bool) []resetRow {
	t.Helper()
	const lockedAge = 3 * time.Minute
	const oldestUnlockedAge = 2 * time.Minute
	now := fixture.accounts.now
	link := func(digest string, offset time.Duration) resetRow {
		return resetRow{digest: digest, userID: fixture.userID, issued: now.Add(-time.Hour), expires: now.Add(offset)}
	}
	locked := link("h", -lockedAge)
	oldest := link("z", -oldestUnlockedAge)
	first, second, third := link("a", 0), link("b", 0), link("c", 0)
	future := link("d", time.Microsecond)
	fixture.seedLinks(t, locked, oldest, second, first, third, future)
	holder, err := fixture.accounts.pool.Begin(ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, ctx, holder) })
	check(t, probeReset(ctx, holder, locked.digest))
	if limited {
		return []resetRow{second, third, future, locked}
	}
	return []resetRow{future, locked}
}

func probeReset(ctx context.Context, database rowReader, digest string) error {
	var found int
	return database.QueryRow(ctx, mocks.ProbeResetToken, digest).Scan(&found)
}

func (fixture credentialFixture) holdReset(t *testing.T, ctx context.Context) pgx.Tx {
	t.Helper()
	connection, err := pgx.ConnectConfig(ctx, fixture.accounts.pool.Config().ConnConfig)
	check(t, err)
	t.Cleanup(func() { check(t, connection.Close(ctx)) })
	holder, err := connection.Begin(ctx)
	check(t, err)
	t.Cleanup(func() { rollback(t, ctx, holder) })
	check(t, probeReset(ctx, holder, mocks.FirstDigest))
	return holder
}

func startCredentialWork(t *testing.T, ctx context.Context, work func(context.Context) error) (<-chan struct{}, func() error) {
	t.Helper()
	worker, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	done := make(chan struct{})
	join := func() error {
		<-done
		return <-result
	}
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		result <- work(worker)
	}()
	return done, join
}

func (fixture credentialFixture) holdCredentialOwner(t *testing.T, ctx context.Context) pgx.Tx {
	t.Helper()
	holder, userID := sessionFixture{pool: fixture.accounts.pool, userID: fixture.userID}.holdOwner(t, ctx)
	if userID != fixture.userID {
		t.Fatalf("locked wrong user: %d", userID)
	}
	return holder
}

func (fixture *credentialFixture) changeLockedOwner(t *testing.T, ctx context.Context, holder pgx.Tx, state string) {
	t.Helper()
	var err error
	switch state {
	case "changed":
		fixture.user.hash = mocks.ReplacementHash
		_, err = holder.Exec(ctx, mocks.ChangeUserHash, fixture.userID, fixture.user.hash)
	case "deleted":
		fixture.user.deleted = &fixture.accounts.now
		_, err = holder.Exec(ctx, mocks.MarkUserDeleted, fixture.userID, fixture.accounts.now)
	case "missing":
		_, err = holder.Exec(ctx, mocks.DeleteOwner, fixture.userID)
	}
	check(t, err)
}

func (fixture credentialFixture) wantOwner(t *testing.T, owner *credentials.StoredUser, missing bool) {
	t.Helper()
	if missing {
		if owner != nil {
			t.Fatal("unexpected credential owner")
		}
		return
	}
	expected := credentials.StoredUser{ID: fixture.userID, Email: fixture.user.email, PasswordHash: fixture.user.hash, Deleted: fixture.user.deleted != nil}
	if owner == nil || *owner != expected {
		t.Fatalf("wrong credential owner for %d", fixture.userID)
	}
}
