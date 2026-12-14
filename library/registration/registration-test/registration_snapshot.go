package registrationtest

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"testing"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

type Row = postgresstoretest.OutboxRow
type (
	Account struct {
		ID                        int64
		Username, Email, Hash     string
		Version                   int
		Created                   time.Time
		Verified, Deleted, Notice *time.Time
	}
	Token struct {
		Email, Digest   string
		Issued, Expires time.Time
		Attempts        int
	}
	Snapshot struct {
		Users  []Account
		Tokens []Token
		Mail   []Row
	}
)

func (fixture *Fixture) Read(t *testing.T) Snapshot {
	t.Helper()
	var state Snapshot
	accounts, err := fixture.Pool.Query(t.Context(), ReadAccounts)
	Must(t, err)
	defer accounts.Close()
	for accounts.Next() {
		var user Account
		Must(t, accounts.Scan(&user.ID, &user.Username, &user.Email, &user.Hash, &user.Version, &user.Created, &user.Verified, &user.Deleted, &user.Notice))
		state.Users = append(state.Users, user)
	}
	Must(t, accounts.Err())
	accounts.Close()
	links, err := fixture.Pool.Query(t.Context(), ReadTokens)
	Must(t, err)
	defer links.Close()
	for links.Next() {
		var token Token
		Must(t, links.Scan(&token.Email, &token.Digest, &token.Issued, &token.Expires, &token.Attempts))
		state.Tokens = append(state.Tokens, token)
	}
	Must(t, links.Err())
	links.Close()
	state.Mail = postgresstoretest.ReadOutboxRows(t, fixture.Pool)
	return state
}

func (fixture *Fixture) Exec(t *testing.T, query string, arguments ...any) {
	t.Helper()
	tag, err := fixture.Pool.Exec(t.Context(), query, arguments...)
	Must(t, err)
	if query == DeleteAccount && tag.RowsAffected() != 1 {
		t.Fatalf("setup affected %d rows", tag.RowsAffected())
	}
}

func instant(first, second *time.Time) bool {
	return first == second || first != nil && second != nil && first.Equal(*second)
}

func equalUser(first, second Account) bool {
	return first.ID == second.ID && first.Username == second.Username && first.Email == second.Email && first.Hash == second.Hash && first.Version == second.Version && first.Created.Equal(second.Created) && instant(first.Verified, second.Verified) && instant(first.Deleted, second.Deleted) && instant(first.Notice, second.Notice)
}

func equalToken(first, second Token) bool {
	return first.Email == second.Email && first.Digest == second.Digest && first.Issued.Equal(second.Issued) && first.Expires.Equal(second.Expires) && first.Attempts == second.Attempts
}

func equalMail(first, second Row) bool {
	return first.ID == second.ID && first.Kind == second.Kind && first.Recipient == second.Recipient && (first.SealedToken == nil) == (second.SealedToken == nil) && bytes.Equal(first.SealedToken, second.SealedToken) && first.ExpiresAt.Equal(second.ExpiresAt) && first.AttemptCount == second.AttemptCount && first.NextAttemptAt.Equal(second.NextAttemptAt) && first.CreatedAt.Equal(second.CreatedAt)
}

func (snapshot Snapshot) Matches(t *testing.T, want Snapshot) {
	t.Helper()
	if !slices.EqualFunc(snapshot.Users, want.Users, equalUser) {
		t.Fatalf("accounts differ: got %d, want %d", len(snapshot.Users), len(want.Users))
	}
	if !slices.EqualFunc(snapshot.Tokens, want.Tokens, equalToken) {
		t.Fatalf("tokens differ: got %d, want %d", len(snapshot.Tokens), len(want.Tokens))
	}
	if !slices.EqualFunc(snapshot.Mail, want.Mail, equalMail) {
		t.Fatalf("messages differ: got %d, want %d", len(snapshot.Mail), len(want.Mail))
	}
}

func (snapshot Snapshot) User(t *testing.T, address string) Account {
	t.Helper()
	for _, user := range snapshot.Users {
		if user.Email == strings.ToLower(address) {
			return user
		}
	}
	t.Fatal("missing account")
	return Account{}
}

func (fixture *Fixture) Credentials(t *testing.T, user Account, input Input) {
	t.Helper()
	if user.ID < 1 || user.Username != input.Username || user.Email != strings.ToLower(input.Email) {
		t.Fatal("wrong account identity")
	}
	match, err := fixture.Verification.Passwords.Verify(t.Context(), input.Password, user.Hash)
	Must(t, err)
	if !match.Matches {
		t.Fatal("wrong password hash")
	}
}

func (fixture *Fixture) lifetime() time.Duration {
	if fixture.Signup.TokenLifetime != 0 {
		return fixture.Signup.TokenLifetime
	}
	return Day
}

func (fixture *Fixture) Raw(t *testing.T, mail Row) string {
	t.Helper()
	if len(mail.SealedToken) == 0 {
		t.Fatal("missing sealed token")
	}
	sealer, err := opaquetoken.NewSealer(fixture.Signup.TokenSealKeys)
	Must(t, err)
	message := outbox.Message{Kind: mail.Kind, Recipient: mail.Recipient}
	tokenValue, err := sealer.Open(mail.SealedToken, message.TokenBinding())
	Must(t, err)
	return tokenValue
}

func (snapshot Snapshot) NewMail(t *testing.T, before Snapshot, retained int) Row {
	t.Helper()
	if len(snapshot.Mail) != retained+1 || len(before.Mail) != retained {
		t.Fatal("wrong message count")
	}
	var added Row
	for _, mail := range snapshot.Mail {
		i := slices.IndexFunc(before.Mail, func(old Row) bool { return old.ID == mail.ID })
		if i < 0 {
			if added.ID != 0 || mail.ID < 1 {
				t.Fatal("unexpected new message ID")
			}
			added = mail
			continue
		}
		if !equalMail(mail, before.Mail[i]) {
			t.Fatal("changed earlier mail")
		}
	}
	if added.ID == 0 {
		t.Fatal("missing new message")
	}
	if added.Kind == outbox.KindEmailVerification {
		before.checkCiphertext(t, added)
	}
	return added
}

func (snapshot Snapshot) checkCiphertext(t *testing.T, added Row) {
	t.Helper()
	if len(added.SealedToken) == 0 {
		t.Fatal("missing verification ciphertext")
	}
	for _, old := range snapshot.Mail {
		if bytes.Equal(old.SealedToken, added.SealedToken) {
			t.Fatal("reused verification ciphertext")
		}
	}
}

func (fixture *Fixture) Issuance(t *testing.T, before Snapshot, input Input) Snapshot {
	t.Helper()
	actual := fixture.Read(t)
	mail := actual.NewMail(t, before, len(before.Mail))
	tokenValue := fixture.Raw(t, mail)
	hasher, err := opaquetoken.NewHasher(fixture.Signup.TokenHashKey)
	Must(t, err)
	timestamp := fixture.Now.Truncate(time.Microsecond)
	expires := timestamp.Add(fixture.lifetime())
	email := strings.ToLower(input.Email)
	want := before
	digest := hasher.Digest(tokenValue)
	for _, old := range before.Tokens {
		if old.Digest == digest {
			t.Fatal("reused verification digest")
		}
	}
	want.Tokens = append(slices.Clone(before.Tokens), Token{Email: email, Digest: digest, Issued: timestamp, Expires: expires})
	slices.SortFunc(want.Tokens, func(first, second Token) int {
		return cmp.Or(strings.Compare(first.Email, second.Email), first.Issued.Compare(second.Issued), strings.Compare(first.Digest, second.Digest))
	})
	want.Mail = append(slices.Clone(before.Mail), Row{ID: mail.ID, Kind: outbox.KindEmailVerification, Recipient: email, SealedToken: mail.SealedToken, CreatedAt: timestamp, NextAttemptAt: timestamp, ExpiresAt: expires})
	actual.Matches(t, want)
	return actual
}

func CredentialsInput(tokenValue string, input Input) verification.VerifyInput {
	return verification.VerifyInput{Token: tokenValue, Username: input.Username, Password: input.Password}
}

func (fixture *Fixture) Seed(t *testing.T, input Input, state string) string {
	t.Helper()
	before := fixture.Read(t)
	signupService := fixture.NewSignup(t, nil)
	err := signupService.Register(t.Context(), input.Email)
	Must(t, err)
	fixture.Starts(t, 0)
	fixture.Expect(t, Accepted(RegistrationOK, LinkQueued, 0))
	saved := fixture.Issuance(t, before, input)
	mail := saved.NewMail(t, before, len(before.Mail))
	tokenValue := fixture.Raw(t, mail)
	if state == Verified || state == Deleted {
		verificationService := fixture.NewVerification(t, nil)
		credentials := CredentialsInput(tokenValue, input)
		err = verificationService.Verify(t.Context(), credentials)
		Must(t, err)
		fixture.Starts(t, 1)
		saved = fixture.Read(t)
		user := saved.User(t, input.Email)
		fixture.Expect(t, Accepted(VerificationOK, Created, user.ID))
		if state == Deleted {
			fixture.Exec(t, DeleteAccount, input.Email, fixture.Now)
		}
	}
	fixture.Advance(0)
	return tokenValue
}

func (fixture *Fixture) Purge(t *testing.T, count int64, want Snapshot) {
	t.Helper()
	verificationService := fixture.NewVerification(t, nil)
	actual, err := verificationService.PurgeExpired(t.Context())
	Must(t, err)
	if actual != count {
		t.Fatalf("purged %d, want %d", actual, count)
	}
	fixture.Expect(t, Purged(count))
	saved := fixture.Read(t)
	saved.Matches(t, want)
}

func (fixture *Fixture) Notice(t *testing.T, before Snapshot) Snapshot {
	t.Helper()
	actual := fixture.Read(t)
	mail := actual.NewMail(t, before, len(before.Mail))
	timestamp := fixture.Now.Truncate(time.Microsecond)
	want := before
	want.Users = slices.Clone(before.Users)
	user := &want.Users[0]
	user.Notice = &timestamp
	want.Mail = append(slices.Clone(before.Mail), Row{ID: mail.ID, Recipient: user.Email, Kind: outbox.KindSignupAttempt, CreatedAt: timestamp, NextAttemptAt: timestamp, ExpiresAt: timestamp.Add(fixture.lifetime())})
	actual.Matches(t, want)
	return actual
}
