package credentialstoretests

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dahl-jar/go-auth/library/credentials"
	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

type resetRow struct {
	digest          string
	userID, mailID  int64
	issued, expires time.Time
	attempts        int
}

func (fixture credentialFixture) firstLink() resetRow {
	now := fixture.now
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

func (fixture credentialFixture) seedLinks(t *testing.T, links ...resetRow) {
	t.Helper()
	for _, link := range links {
		postgresstoretest.Execute(t, fixture.ctx, fixture.pool, mocks.SeedResetToken, link.digest, link.userID, link.issued, link.expires, link.attempts, link.mailID)
	}
}

func (fixture credentialFixture) wantLinks(t *testing.T, expected ...resetRow) {
	t.Helper()
	slices.SortFunc(expected, func(left, right resetRow) int { return cmp.Compare(left.digest, right.digest) })
	rows := testrows.ReadResetTokens(t, t.Context(), fixture.pool)
	for position, actual := range rows {
		if position >= len(expected) {
			t.Fatalf("unexpected link %s", actual.Digest)
		}
		want := expected[position]
		wantRow := testrows.ResetTokenRow{
			MailID:   sql.NullInt64{Int64: want.mailID, Valid: want.mailID != 0},
			UserID:   want.userID,
			Digest:   want.digest,
			Issued:   want.issued,
			Expires:  want.expires,
			Attempts: want.attempts,
		}
		if !testrows.EqualResetTokenRow(actual, wantRow) {
			t.Fatalf("got link %+v, want %+v", actual, want)
		}
	}
	if len(rows) != len(expected) {
		t.Fatalf("got %d links, want %d", len(rows), len(expected))
	}
}

func wantReset(t *testing.T, token *credentials.StoredResetToken, expected resetRow) {
	t.Helper()
	if token == nil || token.UserID != expected.userID || !postgresstoretest.UTC(token.ExpiresAt, expected.expires) || token.Attempts != expected.attempts {
		t.Fatalf("got reset %+v, want %+v", token, expected)
	}
}

func (fixture credentialFixture) purgeLinks(t *testing.T, ctx context.Context, limited bool) []resetRow {
	t.Helper()
	const lockedAge = 3 * time.Minute
	const oldestUnlockedAge = 2 * time.Minute
	now := fixture.now
	link := func(digest string, offset time.Duration) resetRow {
		return resetRow{digest: digest, userID: fixture.userID, issued: now.Add(-time.Hour), expires: now.Add(offset)}
	}
	locked := link("h", -lockedAge)
	oldest := link("z", -oldestUnlockedAge)
	first, second, third := link("a", 0), link("b", 0), link("c", 0)
	future := link("d", time.Microsecond)
	fixture.seedLinks(t, locked, oldest, second, first, third, future)
	holder, err := fixture.pool.Begin(ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { postgresstoretest.Rollback(t, ctx, holder) })
	testlogs.Must(t, testlocks.Probe(ctx, holder, mocks.ProbeResetToken, locked.digest))
	if limited {
		return []resetRow{second, third, future, locked}
	}
	return []resetRow{future, locked}
}

func (fixture credentialFixture) holdReset(t *testing.T, ctx context.Context) pgx.Tx {
	t.Helper()
	connection, err := pgx.ConnectConfig(ctx, fixture.pool.Config().ConnConfig)
	testlogs.Must(t, err)
	t.Cleanup(func() { testlogs.Must(t, connection.Close(ctx)) })
	holder, err := connection.Begin(ctx)
	testlogs.Must(t, err)
	t.Cleanup(func() { postgresstoretest.Rollback(t, ctx, holder) })
	testlogs.Must(t, testlocks.Probe(ctx, holder, mocks.ProbeResetToken, mocks.FirstDigest))
	return holder
}

func (fixture credentialFixture) holdCredentialOwner(t *testing.T, ctx context.Context) pgx.Tx {
	t.Helper()
	holder, userID := postgresstoretest.HoldUser(t, ctx, fixture.pool, fixture.userID)
	if userID != fixture.userID {
		t.Fatalf("locked wrong user: %d", userID)
	}
	return holder
}

func (fixture credentialFixture) wantOwner(t *testing.T, owner *credentials.StoredUser) {
	t.Helper()
	expected := credentials.StoredUser{ID: fixture.userID, Email: fixture.user.Email, PasswordHash: fixture.user.Hash, Deleted: fixture.user.Deleted != nil}
	if owner == nil || *owner != expected {
		t.Fatalf("wrong credential owner for %d", fixture.userID)
	}
}
