package credentialstest

import (
	"slices"
	"testing"
	"time"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/session"
)

func (fixture *Fixture) WantDeletion(t *testing.T, before Snapshot, lifetime time.Duration) {
	t.Helper()
	actual := fixture.Read(t)
	now := fixture.timestamp()
	before.users = slices.Clone(before.users)
	index := slices.IndexFunc(before.users, func(user testrows.UserRow) bool { return user.ID == fixture.UserID })
	if index < 0 {
		t.Fatal("missing deletion owner")
	}
	before.users[index].Deleted = &now
	before.users[index].CredentialVersion++
	before.links = slices.DeleteFunc(slices.Clone(before.links), func(link testrows.ResetTokenRow) bool { return link.UserID == fixture.UserID })
	fixture.expectRevocations(t, &before, "", now)
	before.expectNotice(t, actual, outbox.KindAccountDeleted, OwnerEmail, now, now.Add(lifetime))
	actual.check(t, before)
	fixture.checkSessions(t, "")
	grant, err := fixture.Sessions.Login(t.Context(), session.LoginInput{Identifier: OwnerEmail, Password: fixture.Old})
	testlogs.WantError(t, err, session.ErrInvalidCredentials)
	if grant != (session.Grant{}) {
		t.Fatal("deleted owner received a grant")
	}
}
