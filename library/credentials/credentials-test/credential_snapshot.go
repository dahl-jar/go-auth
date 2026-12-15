package credentialstest

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"

	"github.com/jackc/pgx/v5"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

const malformedHash = "bad"

type Snapshot struct {
	users    []userRow
	links    []linkRow
	sessions []sessionRow
	mail     []postgresstoretest.OutboxRow
}

type userRow struct {
	ID                        int64
	Username, Email, Hash     string
	CredentialVersion         int
	Created                   time.Time
	Verified, Deleted, Notice *time.Time
}

type linkRow struct {
	MailID          sql.NullInt64
	UserID          int64
	Digest          string
	Issued, Expires time.Time
	Attempts        int
}

type sessionRow struct {
	UserID  int64
	Digest  string
	Expires time.Time
	Revoked *time.Time
}

func readRows[Row any](ctx context.Context, t *testing.T, fixture *Fixture, query string) []Row {
	t.Helper()
	rows, err := fixture.Pool.Query(ctx, query)
	must(t, err)
	result, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Row])
	must(t, err)
	return result
}

func (fixture *Fixture) Read(t *testing.T) Snapshot {
	t.Helper()
	return fixture.ReadContext(t.Context(), t)
}

func (fixture *Fixture) ReadContext(ctx context.Context, t *testing.T) Snapshot {
	t.Helper()
	return Snapshot{
		users:    readRows[userRow](ctx, t, fixture, ReadUsers),
		links:    readRows[linkRow](ctx, t, fixture, ReadLinks),
		sessions: readRows[sessionRow](ctx, t, fixture, ReadSessions),
		mail:     readRows[postgresstoretest.OutboxRow](ctx, t, fixture, ReadCredentialMail),
	}
}

func sameTime(first, second *time.Time) bool {
	if first == nil || second == nil {
		return first == second
	}
	return first.Equal(*second)
}

func sameUser(first, second userRow) bool {
	return first.ID == second.ID && first.Username == second.Username && first.Email == second.Email &&
		first.Hash == second.Hash && first.CredentialVersion == second.CredentialVersion && first.Created.Equal(second.Created) &&
		sameTime(first.Verified, second.Verified) && sameTime(first.Deleted, second.Deleted) && sameTime(first.Notice, second.Notice)
}

func sameLink(first, second linkRow) bool {
	return first.UserID == second.UserID && first.Digest == second.Digest && first.Attempts == second.Attempts && first.MailID == second.MailID &&
		first.Issued.Equal(second.Issued) && first.Expires.Equal(second.Expires)
}

func sameSession(first, second sessionRow) bool {
	return first.UserID == second.UserID && first.Digest == second.Digest && first.Expires.Equal(second.Expires) && sameTime(first.Revoked, second.Revoked)
}

func sameMail(first, second postgresstoretest.OutboxRow) bool {
	return first.ID == second.ID && first.Kind == second.Kind && first.Recipient == second.Recipient &&
		first.AttemptCount == second.AttemptCount && bytes.Equal(first.SealedToken, second.SealedToken) &&
		first.ExpiresAt.Equal(second.ExpiresAt) && first.NextAttemptAt.Equal(second.NextAttemptAt) && first.CreatedAt.Equal(second.CreatedAt)
}

func (snapshot Snapshot) check(t *testing.T, want Snapshot) {
	t.Helper()
	if !slices.EqualFunc(snapshot.users, want.users, sameUser) {
		t.Fatal("unexpected account state")
	}
	if !slices.EqualFunc(snapshot.links, want.links, sameLink) {
		t.Fatal("unexpected reset token state")
	}
	if !slices.EqualFunc(snapshot.sessions, want.sessions, sameSession) {
		t.Fatal("unexpected refresh token state")
	}
	if !slices.EqualFunc(snapshot.mail, want.mail, sameMail) {
		t.Fatal("unexpected outbox state")
	}
}

func (fixture *Fixture) WantUnchanged(t *testing.T, before Snapshot, attempts int) {
	t.Helper()
	before.links = slices.Clone(before.links)
	if attempts != 0 {
		index := slices.IndexFunc(before.links, func(link linkRow) bool { return link.UserID == fixture.UserID })
		if index < 0 {
			t.Fatal("missing owner link for attempt delta")
		}
		before.links[index].Attempts += attempts
	}
	fixture.Read(t).check(t, before)
	fixture.wantUnchangedAccess(t, before.users)
}

func (fixture *Fixture) wantUnchangedAccess(t *testing.T, users []userRow) {
	t.Helper()
	for _, user := range users {
		if user.Verified == nil || user.Deleted != nil {
			continue
		}
		grants := fixture.grantsFor(user.ID)
		if grants == nil {
			continue
		}
		for _, grant := range grants {
			if grant.RefreshToken != "" {
				fixture.WantGrant(t, grant, user.ID)
			}
		}
		if user.Hash == malformedHash {
			grant, err := fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: user.Email, Password: fixture.Old})
			WantError(t, err, password.ErrHashMalformed)
			if grant != (session.Grant{}) {
				t.Fatal("malformed password hash returned a grant")
			}
			continue
		}
		fixture.login(t, user.Email, fixture.Old, user.ID)
	}
}

func (fixture *Fixture) timestamp() time.Time {
	return fixture.Now.UTC().Truncate(time.Microsecond)
}

func (fixture *Fixture) Digest(t *testing.T, token string) string {
	t.Helper()
	tokens, err := opaquetoken.NewHasher(fixture.HashKey)
	must(t, err)
	return tokens.Digest(token)
}

func (fixture *Fixture) WantReplacement(t *testing.T, before Snapshot, kept, secret string, expiry time.Time) {
	t.Helper()
	actual := fixture.Read(t)
	index := slices.IndexFunc(before.users, func(user userRow) bool { return user.ID == fixture.UserID })
	if index < 0 || len(actual.users) != len(before.users) {
		t.Fatal("missing replacement owner or changed account count")
	}
	owner := before.users[index]
	if owner.CredentialVersion != InitialVersion || owner.Hash == actual.users[index].Hash {
		t.Fatal("password hash unchanged or unexpected initial version")
	}
	now := fixture.timestamp()
	owner.Hash = actual.users[index].Hash
	owner.CredentialVersion++
	if owner.Verified == nil {
		owner.Verified = &now
	}
	before.users = slices.Clone(before.users)
	before.users[index] = owner
	before.links = slices.DeleteFunc(slices.Clone(before.links), func(link linkRow) bool { return link.UserID == owner.ID })
	fixture.expectRevocations(t, &before, kept, now)
	before.expectNotice(t, actual, owner.Email, now, expiry)
	actual.check(t, before)
	fixture.checkSessions(t, kept)
	fixture.login(t, owner.Email, secret, owner.ID)
	if secret != fixture.Old {
		grant, err := fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: owner.Email, Password: fixture.Old})
		WantError(t, err, session.ErrInvalidCredentials)
		if grant != (session.Grant{}) {
			t.Fatal("old password returned a grant")
		}
	}
	fixture.wantImmediateLink(t, owner.Email)
}

func (fixture *Fixture) expectRevocations(t *testing.T, before *Snapshot, kept string, now time.Time) {
	t.Helper()
	before.sessions = slices.Clone(before.sessions)
	keptDigest := fixture.Digest(t, kept)
	for index, row := range before.sessions {
		if row.UserID != fixture.UserID || row.Revoked != nil {
			continue
		}
		if kept != "" && row.Digest == keptDigest && row.Expires.After(now) {
			continue
		}
		before.sessions[index].Revoked = &now
	}
}

func (before *Snapshot) expectNotice(t *testing.T, actual Snapshot, email string, now, expiry time.Time) {
	t.Helper()
	before.mail = slices.DeleteFunc(slices.Clone(before.mail), func(row postgresstoretest.OutboxRow) bool {
		return row.Kind == outbox.KindPasswordReset && row.Recipient == email
	})
	if len(actual.mail) != len(before.mail)+1 {
		t.Fatal("expected one new notice")
	}
	notice := actual.mail[len(before.mail)]
	if notice.SealedToken != nil || notice.ID <= 0 {
		t.Fatal("expected a tokenless notice")
	}
	for _, row := range before.mail {
		if row.ID == notice.ID {
			t.Fatal("notice was not inserted")
		}
	}
	before.mail = append(before.mail, postgresstoretest.OutboxRow{ID: notice.ID, Kind: outbox.KindPasswordChanged, Recipient: email, CreatedAt: now, NextAttemptAt: now, ExpiresAt: expiry.Truncate(time.Microsecond)})
}

func (fixture *Fixture) wantImmediateLink(t *testing.T, email string) {
	t.Helper()
	config := fixture.Reset
	config.Store = Wrap(postgresstore.NewCredentialStore(fixture.Pool))
	config.Logger = slog.New(slog.DiscardHandler)
	config.TokenHashKey = slices.Clone(fixture.HashKey)
	config.TokenSealKeys = [][]byte{slices.Clone(fixture.SealKeys[0])}
	service, err := reset.NewService(config)
	must(t, err)
	must(t, service.Request(t.Context(), email))
	fixture.openLink(t, email, fixture.Read(t))
}

func (fixture *Fixture) checkSessions(t *testing.T, kept string) {
	t.Helper()
	for _, grant := range []session.Grant{fixture.Caller, fixture.Second} {
		if grant.RefreshToken == "" {
			continue
		}
		if grant.RefreshToken != kept {
			fixture.WantRevoked(t, grant)
			continue
		}
		fixture.wantInvalidAccess(t, grant)
		fixture.wantRefresh(t, grant, fixture.UserID)
	}
	if fixture.Other.RefreshToken != "" {
		fixture.WantGrant(t, fixture.Other, fixture.OtherID)
	}
}

func (fixture *Fixture) wantAccess(t *testing.T, grant session.Grant, userID int64) {
	t.Helper()
	id, err := fixture.Sessions.CheckAccessToken(t.Context(), grant.AccessToken)
	must(t, err)
	if id != userID || grant.UserID != userID {
		t.Fatal("wrong session owner")
	}
}

func (fixture *Fixture) wantRefresh(t *testing.T, grant session.Grant, userID int64) {
	t.Helper()
	renewed, err := fixture.Sessions.Refresh(t.Context(), grant.RefreshToken)
	must(t, err)
	fixture.wantAccess(t, renewed, userID)
}

func (fixture *Fixture) WantGrant(t *testing.T, grant session.Grant, userID int64) {
	t.Helper()
	fixture.wantAccess(t, grant, userID)
	fixture.wantRefresh(t, grant, userID)
}

func (fixture *Fixture) wantInvalidAccess(t *testing.T, grant session.Grant) {
	t.Helper()
	id, err := fixture.Sessions.CheckAccessToken(t.Context(), grant.AccessToken)
	if id != 0 || !errors.Is(err, accesstoken.ErrInvalid) {
		t.Fatalf("old access: id=%d error=%v", id, err)
	}
}

func (fixture *Fixture) WantRevoked(t *testing.T, grant session.Grant) {
	t.Helper()
	fixture.wantInvalidAccess(t, grant)
	renewed, err := fixture.Sessions.Refresh(t.Context(), grant.RefreshToken)
	WantError(t, err, session.ErrInvalidRefreshToken)
	if renewed != (session.Grant{}) {
		t.Fatal("revoked session returned a grant")
	}
}

func resetMail(t *testing.T, snapshot Snapshot, email string) postgresstoretest.OutboxRow {
	t.Helper()
	var mail postgresstoretest.OutboxRow
	for _, row := range snapshot.mail {
		if row.Kind != outbox.KindPasswordReset || row.Recipient != email {
			continue
		}
		if mail.ID != 0 {
			t.Fatal("duplicate reset mail")
		}
		mail = row
	}
	if len(mail.SealedToken) == 0 {
		t.Fatal("missing sealed reset token")
	}
	return mail
}

func (fixture *Fixture) openLink(t *testing.T, email string, snapshot Snapshot) string {
	t.Helper()
	mail := resetMail(t, snapshot, email)
	sealer, err := opaquetoken.NewSealer(fixture.SealKeys)
	must(t, err)
	message := outbox.Message{Kind: mail.Kind, Recipient: email}
	token, err := sealer.Open(mail.SealedToken, message.TokenBinding())
	must(t, err)
	for _, wrong := range []outbox.Message{{Kind: outbox.KindPasswordChanged, Recipient: email}, {Kind: mail.Kind, Recipient: "wrong-" + email}} {
		_, err = sealer.Open(mail.SealedToken, wrong.TokenBinding())
		WantError(t, err, opaquetoken.ErrSealInvalid)
	}
	digest := fixture.Digest(t, token)
	for _, link := range snapshot.links {
		if link.Digest != digest {
			continue
		}
		for _, user := range snapshot.users {
			if user.ID == link.UserID && user.Email == email {
				return token
			}
		}
	}
	t.Fatal("reset digest missing or belongs to another account")
	return ""
}

func (fixture *Fixture) WantLink(t *testing.T, email string, lifetime time.Duration) {
	t.Helper()
	snapshot := fixture.Read(t)
	mail := resetMail(t, snapshot, email)
	now := fixture.timestamp()
	expiry := now.Add(lifetime)
	if !mail.CreatedAt.Equal(now) || !mail.NextAttemptAt.Equal(now) || !mail.ExpiresAt.Equal(expiry) || mail.AttemptCount != 0 {
		t.Fatal("unexpected reset mail schedule")
	}
	digest := fixture.Digest(t, fixture.openLink(t, email, snapshot))
	for _, link := range snapshot.links {
		if link.Digest == digest && link.Issued.Equal(now) && link.Expires.Equal(expiry) && link.Attempts == 0 {
			return
		}
	}
	t.Fatal("unexpected reset link times or attempts")
}

func (fixture *Fixture) grantsFor(userID int64) []session.Grant {
	switch userID {
	case fixture.UserID:
		return []session.Grant{fixture.Caller, fixture.Second}
	case fixture.OtherID:
		return []session.Grant{fixture.Other}
	default:
		return nil
	}
}
