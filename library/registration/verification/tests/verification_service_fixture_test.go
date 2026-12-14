package verificationtests

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	defaultBatch  = 1000
	maxName       = 50
	maxPassword   = 128
	maxToken      = 128
	shortPassword = "abc"
	upperUser     = "USER"
	link          = "link"
	secondIssue   = registrationtest.Cooldown + time.Second
	afterExpiry   = registrationtest.Day + time.Second
	invalidName   = "invalid username"
	badPassword   = "password rejected"
	missing       = "token not found"
	unavailable   = "token not found or account exists"
	tooLong       = "token too long"
	shortName     = "aa"
)

func wantSnapshot(t *testing.T, fixture *registrationtest.Fixture, want registrationtest.Snapshot) {
	t.Helper()
	got := fixture.Read(t)
	got.Matches(t, want)
}

func afterAttempt(t *testing.T, fixture *registrationtest.Fixture, token string) registrationtest.Snapshot {
	t.Helper()
	hasher, err := opaquetoken.NewHasher(fixture.Verification.TokenHashKey)
	registrationtest.Must(t, err)
	digest := hasher.Digest(token)
	want := fixture.Read(t)
	for i, storedToken := range want.Tokens {
		if storedToken.Digest == digest {
			want.Tokens[i].Attempts++
			return want
		}
	}
	t.Fatal("missing verification link")
	return want
}

func createdAccount(t *testing.T, fixture *registrationtest.Fixture, want registrationtest.Snapshot, input registrationtest.Input) (registrationtest.Snapshot, registrationtest.Snapshot, registrationtest.Line) {
	t.Helper()
	saved := fixture.Read(t)
	user := saved.User(t, input.Email)
	fixture.Credentials(t, user, input)
	createdAt := fixture.Now
	email := strings.ToLower(input.Email)
	want.Users = append(want.Users, registrationtest.Account{ID: user.ID, Username: input.Username, Email: email, Hash: user.Hash, Created: createdAt, Verified: &createdAt})
	want.Tokens = slices.DeleteFunc(want.Tokens, func(storedToken registrationtest.Token) bool { return storedToken.Email == email })
	want.Mail = slices.DeleteFunc(want.Mail, func(mail registrationtest.Row) bool {
		return mail.Recipient == email && mail.Kind == outbox.KindEmailVerification
	})

	return saved, want, registrationtest.Accepted(registrationtest.VerificationOK, registrationtest.Created, user.ID)
}

func wantCreated(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, input registrationtest.Input) registrationtest.Line {
	t.Helper()
	saved, want, event := createdAccount(t, fixture, before, input)
	saved.Matches(t, want)
	return event
}

func wantSuccess(t *testing.T, fixture *registrationtest.Fixture, err error, before registrationtest.Snapshot, input registrationtest.Input) {
	t.Helper()
	registrationtest.Must(t, err)
	fixture.Starts(t, 1)
	fixture.Expect(t, wantCreated(t, fixture, before, input))
}

func wantRefusal(t *testing.T, fixture *registrationtest.Fixture, err, expected error, reason string, want registrationtest.Snapshot) {
	t.Helper()
	registrationtest.WantError(t, err, expected)
	fixture.Starts(t, 0)
	fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
	wantSnapshot(t, fixture, want)
}

func wantService(t *testing.T, service *verification.Service, err error, message string) {
	t.Helper()
	if message == "" {
		registrationtest.Must(t, err)
		if service == nil {
			t.Fatal("nil service for valid settings")
		}
	} else if service != nil || err == nil || err.Error() != message {
		t.Fatalf("service=%t error=%v, want nil and %q", service != nil, err, message)
	}
}

func wantUninitialized(t *testing.T, err error) {
	t.Helper()
	registrationtest.WantError(t, err, registration.ErrUninitialized)
	if err.Error() != "registration: uninitialized service" {
		t.Fatalf("guard error = %v", err)
	}
}

func defaultService(t *testing.T) (*registrationtest.Fixture, *registrationtest.Store, *verification.Service) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.Verification.Logger)
	fixture.Verification.Now, fixture.Verification.Logger = nil, nil
	store := &registrationtest.Store{}
	service := fixture.NewVerification(t, store)

	return fixture, store, service
}

func passwordCase(t *testing.T, kind string) (*registrationtest.Fixture, verification.VerifyInput, error) {
	t.Helper()
	const (
		minimum    = 8
		overBcrypt = 73
	)
	fixture := registrationtest.NewFixture(t)
	fixture.Seed(t, registrationtest.Other(), registrationtest.Verified)
	token := fixture.Seed(t, fixture.Input, link)
	input := registrationtest.CredentialsInput(token, fixture.Input)
	input.Username = registrationtest.OtherName
	var policy password.PolicyConfig
	var want error
	switch kind {
	case "short":
		input.Password, want = shortPassword, password.ErrTooShort
	case "long":
		input.Password, want = strings.Repeat("x", maxPassword+1), password.ErrOverMaxLength
	case "common":
		policy.MinLength = minimum
		input.Password, want = "password", password.ErrCommon
	case "hook":
		want = errors.New(input.Password)
		policy.Check = func(context.Context, string) error { return want }
	case "bcrypt":
		fixture.Verification.Passwords = fixture.Hasher(t, password.Config{WriteBcrypt: true})
		input.Username = fixture.Input.Username
		input.Password = strings.Repeat("x", overBcrypt)
		want = password.ErrTooLong
	}
	policyValidator, err := password.NewPolicy(policy)
	registrationtest.Must(t, err)
	fixture.Verification.Policy = policyValidator

	return fixture, input, want
}

func wantPasswordError(t *testing.T, fixture *registrationtest.Fixture, err, want error, before registrationtest.Snapshot, kind string) {
	t.Helper()
	registrationtest.WantError(t, err, want)
	if err.Error() != want.Error() {
		t.Fatal("password error wrapped")
	}
	if kind == "hook" {
		if !errors.Is(want, err) {
			t.Fatal("policy error replaced")
		}
		fixture.Expect(t)
	} else {
		fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, badPassword, 0))
	}
	fixture.Starts(t, 0)
	wantSnapshot(t, fixture, before)
}

func reservedName(t *testing.T, state string) (*registrationtest.Fixture, verification.VerifyInput) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	fixture.Seed(t, fixture.Input, state)
	other := registrationtest.Other()
	token := fixture.Seed(t, other, link)
	input := registrationtest.CredentialsInput(token, other)
	input.Username = upperUser

	return fixture, input
}

func invalidRetry(input verification.VerifyInput, reason string) (verification.VerifyInput, error) {
	invalid := input
	want := registration.ErrUsernameTaken
	switch reason {
	case invalidName:
		invalid.Username, want = shortName, registration.ErrInvalidUsername
	case badPassword:
		invalid.Password, want = shortPassword, password.ErrTooShort
	default:
		invalid.Username = upperUser
	}

	return invalid, want
}

func ownerLink(t *testing.T, fixture *registrationtest.Fixture, state string) string {
	t.Helper()
	fixture.Seed(t, fixture.Input, state)
	token := rand.Text()
	hasher, err := opaquetoken.NewHasher(fixture.Verification.TokenHashKey)
	registrationtest.Must(t, err)
	ctx := t.Context()
	email := strings.ToLower(fixture.Input.Email)
	err = fixture.Verification.Store.InTransaction(ctx, func(transaction registration.Tx) error {
		owner, err := transaction.LockEmail(ctx, email)
		if err != nil {
			return err
		}
		if owner == nil {
			return errors.New("missing owner")
		}
		return transaction.InsertVerification(ctx, email, hasher.Digest(token), fixture.Now, fixture.Now.Add(registrationtest.Day))
	})
	registrationtest.Must(t, err)
	return token
}

func invalidToken(t *testing.T, state string, age time.Duration, taken bool) (*registrationtest.Fixture, verification.VerifyInput, registrationtest.Snapshot) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	other := registrationtest.Other()
	var token string
	switch state {
	case registrationtest.Verified, registrationtest.Deleted:
		token = ownerLink(t, fixture, state)
	case "used":
		token = fixture.Seed(t, fixture.Input, registrationtest.Verified)
	default:
		fixture.Seed(t, fixture.Input, registrationtest.Verified)
		token = strings.Repeat("x", maxToken)
		if age != 0 {
			token = fixture.Seed(t, other, link)
			fixture.Advance(age)
		}
	}
	before := fixture.Read(t)
	if age != 0 {
		before = afterAttempt(t, fixture, token)
	}
	input := verification.VerifyInput{Token: token, Username: shortName, Password: shortPassword}
	if taken {
		input.Username, input.Password = upperUser, other.Password
	}

	return fixture, input, before
}

type ownerConflict struct {
	store   registrationtest.Store
	steps   []string
	ownerID int64
	want    registrationtest.Snapshot
}

func newOwnerConflict(t *testing.T, fixture *registrationtest.Fixture, token string, late bool) *ownerConflict {
	t.Helper()
	conflict := &ownerConflict{want: afterAttempt(t, fixture, token), steps: []string{registrationtest.EmailStep, registrationtest.VerificationStep}}
	insertOwner := func() {
		user := postgresstoretest.User{Username: registrationtest.OtherName, Email: strings.ToLower(fixture.Input.Email), PasswordHash: rand.Text(), EmailVerified: true}
		conflict.ownerID = postgresstoretest.InsertUser(t, fixture.Pool, user)
		saved := fixture.Read(t)
		conflict.want.Users = saved.Users
	}
	insert := func(context.Context) error {
		insertOwner()
		return nil
	}
	if late {
		conflict.store.After = insert
		conflict.steps = append(conflict.steps, registrationtest.CreateStep)
	} else {
		conflict.store.BeforeTransaction = insert
	}

	return conflict
}

func (conflict *ownerConflict) wantConflict(t *testing.T, fixture *registrationtest.Fixture, err error) {
	t.Helper()
	registrationtest.WantError(t, err, registration.ErrInvalidToken)
	ownerID := conflict.ownerID
	if ownerID == 0 || !slices.Equal(conflict.store.Steps, conflict.steps) {
		t.Fatalf("owner=%d steps=%v", ownerID, conflict.store.Steps)
	}
	if slices.Contains(conflict.steps, registrationtest.CreateStep) {
		ownerID = 0
	}
	fixture.Starts(t, 1)
	fixture.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, "account exists", ownerID))
	wantSnapshot(t, fixture, conflict.want)
}

func attemptInputs(t *testing.T, fixture *registrationtest.Fixture, maximum int, otherLink bool) (registrationtest.Input, verification.VerifyInput, verification.VerifyInput) {
	t.Helper()
	fixture.Verification.MaxVerifyAttempts = maximum
	fixture.Seed(t, fixture.Input, registrationtest.Verified)
	other := registrationtest.Other()
	token := fixture.Seed(t, other, link)
	input := registrationtest.CredentialsInput(token, other)
	if otherLink {
		fixture.Advance(secondIssue)
		input.Token = fixture.Seed(t, other, link)
	}
	reserved := registrationtest.CredentialsInput(token, other)
	reserved.Username = upperUser
	return other, input, reserved
}
