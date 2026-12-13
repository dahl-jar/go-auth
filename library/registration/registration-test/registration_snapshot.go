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

func (f *Fixture) Read(t *testing.T) Snapshot {
	t.Helper()
	var state Snapshot
	accounts, err := f.Pool.Query(t.Context(), ReadAccounts)
	Must(t, err)
	defer accounts.Close()
	for accounts.Next() {
		var u Account
		Must(t, accounts.Scan(&u.ID, &u.Username, &u.Email, &u.Hash, &u.Version, &u.Created, &u.Verified, &u.Deleted, &u.Notice))
		state.Users = append(state.Users, u)
	}
	Must(t, accounts.Err())
	accounts.Close()
	links, err := f.Pool.Query(t.Context(), ReadTokens)
	Must(t, err)
	defer links.Close()
	for links.Next() {
		var v Token
		Must(t, links.Scan(&v.Email, &v.Digest, &v.Issued, &v.Expires, &v.Attempts))
		state.Tokens = append(state.Tokens, v)
	}
	Must(t, links.Err())
	links.Close()
	state.Mail = postgresstoretest.ReadOutboxRows(t, f.Pool)
	return state
}

func (f *Fixture) Exec(t *testing.T, q string, args ...any) {
	t.Helper()
	tag, err := f.Pool.Exec(t.Context(), q, args...)
	Must(t, err)
	if q == DeleteAccount && tag.RowsAffected() != 1 {
		t.Fatalf("setup affected %d rows", tag.RowsAffected())
	}
}

func instant(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }

func equalUser(a, b Account) bool {
	return a.ID == b.ID && a.Username == b.Username && a.Email == b.Email && a.Hash == b.Hash && a.Version == b.Version && a.Created.Equal(b.Created) && instant(a.Verified, b.Verified) && instant(a.Deleted, b.Deleted) && instant(a.Notice, b.Notice)
}

func equalToken(a, b Token) bool {
	return a.Email == b.Email && a.Digest == b.Digest && a.Issued.Equal(b.Issued) && a.Expires.Equal(b.Expires) && a.Attempts == b.Attempts
}

func equalMail(a, b Row) bool {
	return a.ID == b.ID && a.Kind == b.Kind && a.Recipient == b.Recipient && (a.SealedToken == nil) == (b.SealedToken == nil) && bytes.Equal(a.SealedToken, b.SealedToken) && a.ExpiresAt.Equal(b.ExpiresAt) && a.AttemptCount == b.AttemptCount && a.NextAttemptAt.Equal(b.NextAttemptAt) && a.CreatedAt.Equal(b.CreatedAt)
}

func (s Snapshot) Matches(t *testing.T, want Snapshot) {
	t.Helper()
	if !slices.EqualFunc(s.Users, want.Users, equalUser) {
		t.Fatalf("accounts differ: got %d, want %d", len(s.Users), len(want.Users))
	}
	if !slices.EqualFunc(s.Tokens, want.Tokens, equalToken) {
		t.Fatalf("tokens differ: got %d, want %d", len(s.Tokens), len(want.Tokens))
	}
	if !slices.EqualFunc(s.Mail, want.Mail, equalMail) {
		t.Fatalf("messages differ: got %d, want %d", len(s.Mail), len(want.Mail))
	}
}

func (s Snapshot) User(t *testing.T, address string) Account {
	t.Helper()
	for _, u := range s.Users {
		if u.Email == strings.ToLower(address) {
			return u
		}
	}
	t.Fatal("missing account")
	return Account{}
}

func (f *Fixture) Credentials(t *testing.T, u Account, in Input) {
	t.Helper()
	if u.ID < 1 || u.Username != in.Username || u.Email != strings.ToLower(in.Email) {
		t.Fatal("wrong account identity")
	}
	match, err := f.Verification.Passwords.Verify(t.Context(), in.Password, u.Hash)
	Must(t, err)
	if !match.Matches {
		t.Fatal("wrong password hash")
	}
}

func (f *Fixture) lifetime() time.Duration {
	if f.Signup.TokenLifetime != 0 {
		return f.Signup.TokenLifetime
	}
	return Day
}

func (f *Fixture) Raw(t *testing.T, m Row) string {
	t.Helper()
	if len(m.SealedToken) == 0 {
		t.Fatal("missing sealed token")
	}
	sealer, err := opaquetoken.NewSealer(f.Signup.TokenSealKeys)
	Must(t, err)
	message := outbox.Message{Kind: m.Kind, Recipient: m.Recipient}
	raw, err := sealer.Open(m.SealedToken, message.TokenBinding())
	Must(t, err)
	return raw
}

func (got Snapshot) NewMail(t *testing.T, before Snapshot, retained int) Row {
	t.Helper()
	if len(got.Mail) != retained+1 || len(before.Mail) != retained {
		t.Fatal("wrong message count")
	}
	var added Row
	for _, m := range got.Mail {
		i := slices.IndexFunc(before.Mail, func(old Row) bool { return old.ID == m.ID })
		if i < 0 {
			if added.ID != 0 || m.ID < 1 {
				t.Fatal("unexpected new message ID")
			}
			added = m
			continue
		}
		if !equalMail(m, before.Mail[i]) {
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

func (before Snapshot) checkCiphertext(t *testing.T, added Row) {
	t.Helper()
	if len(added.SealedToken) == 0 {
		t.Fatal("missing verification ciphertext")
	}
	for _, old := range before.Mail {
		if bytes.Equal(old.SealedToken, added.SealedToken) {
			t.Fatal("reused verification ciphertext")
		}
	}
}

func (f *Fixture) Issuance(t *testing.T, before Snapshot, in Input) Snapshot {
	t.Helper()
	got := f.Read(t)
	m := got.NewMail(t, before, len(before.Mail))
	raw := f.Raw(t, m)
	h, err := opaquetoken.NewHasher(f.Signup.TokenHashKey)
	Must(t, err)
	at := f.Now.Truncate(time.Microsecond)
	expires := at.Add(f.lifetime())
	email := strings.ToLower(in.Email)
	want := before
	digest := h.Digest(raw)
	for _, old := range before.Tokens {
		if old.Digest == digest {
			t.Fatal("reused verification digest")
		}
	}
	want.Tokens = append(slices.Clone(before.Tokens), Token{Email: email, Digest: digest, Issued: at, Expires: expires})
	slices.SortFunc(want.Tokens, func(a, b Token) int {
		return cmp.Or(strings.Compare(a.Email, b.Email), a.Issued.Compare(b.Issued), strings.Compare(a.Digest, b.Digest))
	})
	want.Mail = append(slices.Clone(before.Mail), Row{ID: m.ID, Kind: outbox.KindEmailVerification, Recipient: email, SealedToken: m.SealedToken, CreatedAt: at, NextAttemptAt: at, ExpiresAt: expires})
	got.Matches(t, want)
	return got
}

func CredentialsInput(raw string, in Input) verification.VerifyInput {
	return verification.VerifyInput{Token: raw, Username: in.Username, Password: in.Password}
}

func (f *Fixture) Seed(t *testing.T, in Input, state string) string {
	t.Helper()
	before := f.Read(t)
	s := f.NewSignup(t, nil)
	err := s.Register(t.Context(), in.Email)
	Must(t, err)
	f.Starts(t, 0)
	f.Expect(t, Accepted(RegistrationOK, LinkQueued, 0))
	saved := f.Issuance(t, before, in)
	m := saved.NewMail(t, before, len(before.Mail))
	raw := f.Raw(t, m)
	if state == Verified || state == Deleted {
		v := f.NewVerification(t, nil)
		credentials := CredentialsInput(raw, in)
		err = v.Verify(t.Context(), credentials)
		Must(t, err)
		f.Starts(t, 1)
		saved = f.Read(t)
		u := saved.User(t, in.Email)
		f.Expect(t, Accepted(VerificationOK, Created, u.ID))
		if state == Deleted {
			f.Exec(t, DeleteAccount, in.Email, f.Now)
		}
	}
	f.Advance(0)
	return raw
}

func (f *Fixture) Purge(t *testing.T, n int64, want Snapshot) {
	t.Helper()
	s := f.NewVerification(t, nil)
	got, err := s.PurgeExpired(t.Context())
	Must(t, err)
	if got != n {
		t.Fatalf("purged %d, want %d", got, n)
	}
	f.Expect(t, Purged(n))
	saved := f.Read(t)
	saved.Matches(t, want)
}

func (f *Fixture) Notice(t *testing.T, before Snapshot) Snapshot {
	t.Helper()
	got := f.Read(t)
	m := got.NewMail(t, before, len(before.Mail))
	at := f.Now.Truncate(time.Microsecond)
	want := before
	want.Users = slices.Clone(before.Users)
	u := &want.Users[0]
	u.Notice = &at
	want.Mail = append(slices.Clone(before.Mail), Row{ID: m.ID, Recipient: u.Email, Kind: outbox.KindSignupAttempt, CreatedAt: at, NextAttemptAt: at, ExpiresAt: at.Add(f.lifetime())})
	got.Matches(t, want)
	return got
}
