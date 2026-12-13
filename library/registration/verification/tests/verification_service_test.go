package verificationtests

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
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
	"github.com/dahl-jar/go-auth/library/registration/signup"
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

func matches(t *testing.T, f *registrationtest.Fixture, want registrationtest.Snapshot) {
	t.Helper()
	got := f.Read(t)
	got.Matches(t, want)
}

func attempted(t *testing.T, f *registrationtest.Fixture, raw string) registrationtest.Snapshot {
	t.Helper()
	h, err := opaquetoken.NewHasher(f.Verification.TokenHashKey)
	registrationtest.Must(t, err)
	digest := h.Digest(raw)
	want := f.Read(t)
	for i, v := range want.Tokens {
		if v.Digest == digest {
			want.Tokens[i].Attempts++
			return want
		}
	}
	t.Fatal("missing verification link")
	return want
}

func created(t *testing.T, f *registrationtest.Fixture, want registrationtest.Snapshot, in registrationtest.Input, notice bool) registrationtest.Line {
	t.Helper()
	saved := f.Read(t)
	u := saved.User(t, in.Email)
	f.Credentials(t, u, in)
	at := f.Now
	email := strings.ToLower(in.Email)
	want.Users = append(want.Users, registrationtest.Account{ID: u.ID, Username: in.Username, Email: email, Hash: u.Hash, Created: at, Verified: &at})
	want.Tokens = slices.DeleteFunc(want.Tokens, func(v registrationtest.Token) bool { return v.Email == email })
	want.Mail = slices.DeleteFunc(want.Mail, func(m registrationtest.Row) bool {
		return m.Recipient == email && m.Kind == outbox.KindEmailVerification
	})
	if notice {
		f.Notice(t, want)
	} else {
		saved.Matches(t, want)
	}
	return registrationtest.Accepted(registrationtest.VerificationOK, registrationtest.Created, u.ID)
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	f := registrationtest.NewFixture(t)
	for _, tc := range []struct {
		name, want string
		change     func(*verification.Config)
	}{
		{"should reject a missing store", "verification: missing registration store", func(c *verification.Config) { c.Store = nil }},
		{"should reject a missing hasher", "verification: missing password hasher", func(c *verification.Config) { c.Passwords = nil }},
		{"should reject a missing policy", "verification: missing password policy", func(c *verification.Config) { c.Policy = nil }},
		{"should reject a short key", "opaquetoken: key requires 32 bytes or more", func(c *verification.Config) { c.TokenHashKey = c.TokenHashKey[:opaquetoken.MinKeyBytes-1] }},
		{"should reject a negative batch", "verification: PurgeBatch requires at least one link", func(c *verification.Config) { c.PurgeBatch = -1 }},
		{"should reject a negative limit", "verification: MaxVerifyAttempts requires at least one attempt", func(c *verification.Config) { c.MaxVerifyAttempts = -1 }},
		{"should reject a limit without room for exhaustion", "verification: MaxVerifyAttempts exceeds 2147483646", func(c *verification.Config) { c.MaxVerifyAttempts = math.MaxInt32 }},
		{"should accept the maximum limit", "", func(c *verification.Config) { c.MaxVerifyAttempts = math.MaxInt32 - 1 }},
		{"should accept minimum settings", "", func(c *verification.Config) { c.PurgeBatch, c.MaxVerifyAttempts = 1, 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := f.Verification
			tc.change(&c)
			s, err := verification.NewService(c)
			if tc.want == "" {
				registrationtest.Must(t, err)
				if s == nil {
					t.Fatal("nil service for valid settings")
				}
			} else if s != nil || err == nil || err.Error() != tc.want {
				t.Fatalf("service=%t error=%v, want nil and %q", s != nil, err, tc.want)
			}
			f.Expect(t)
		})
	}
}

func TestShouldRejectUninitializedService(t *testing.T) {
	for name, s := range map[string]*verification.Service{"nil": nil, "zero": {}} {
		t.Run("should reject verification on "+name+" service", func(t *testing.T) {
			err := s.Verify(t.Context(), verification.VerifyInput{})
			uninitialized(t, err)
		})
		t.Run("should reject purge on "+name+" service", func(t *testing.T) {
			n, err := s.PurgeExpired(t.Context())
			uninitialized(t, err)
			if n != 0 {
				t.Fatalf("purge count = %d", n)
			}
		})
	}
}

func uninitialized(t *testing.T, err error) {
	t.Helper()
	registrationtest.WantError(t, err, registration.ErrUninitialized)
	if err.Error() != "registration: uninitialized service" {
		t.Fatalf("guard error = %v", err)
	}
}

func TestShouldUseDefaults(t *testing.T) {
	f := registrationtest.NewFixture(t)
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(f.Verification.Logger)
	f.Verification.Now, f.Verification.Logger = nil, nil
	store := &registrationtest.Store{}
	s := f.NewVerification(t, store)
	n, err := s.PurgeExpired(t.Context())
	registrationtest.Must(t, err)
	if n != 0 || store.Limit != defaultBatch {
		t.Fatalf("purge count=%d limit=%d", n, store.Limit)
	}
	f.Expect(t, registrationtest.Purged(0))
	matches(t, f, registrationtest.Snapshot{})
}

func refusal(t *testing.T, f *registrationtest.Fixture, in verification.VerifyInput, want error, reason string) {
	t.Helper()
	before := attempted(t, f, in.Token)
	s := f.NewVerification(t, nil)
	err := s.Verify(t.Context(), in)
	registrationtest.WantError(t, err, want)
	f.Starts(t, 0)
	f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
	matches(t, f, before)
}

func TestShouldRejectInvalidInput(t *testing.T) {
	for label, name := range map[string]string{"short": shortName, "long": strings.Repeat("x", maxName+1), "spaced": "a b", "newline": "abc\n", "non-ASCII": "åbc"} {
		t.Run("should reject "+label+" name before password", func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			raw := f.Seed(t, f.Input, link)
			in := verification.VerifyInput{Token: raw, Username: name, Password: shortPassword}
			refusal(t, f, in, registration.ErrInvalidUsername, invalidName)
		})
	}
}

func TestShouldReturnPasswordErrors(t *testing.T) {
	const (
		minimum    = 8
		overBcrypt = 73
	)
	for _, kind := range []string{"short", "long", "common", "hook", "bcrypt"} {
		t.Run("should return "+kind+" error unchanged", func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, registrationtest.Other(), registrationtest.Verified)
			raw := f.Seed(t, f.Input, link)
			before := attempted(t, f, raw)
			in := registrationtest.CredentialsInput(raw, f.Input)
			in.Username = registrationtest.OtherName
			var policy password.PolicyConfig
			var want error
			switch kind {
			case "short":
				in.Password, want = shortPassword, password.ErrTooShort
			case "long":
				in.Password, want = strings.Repeat("x", maxPassword+1), password.ErrOverMaxLength
			case "common":
				policy.MinLength = minimum
				in.Password, want = "password", password.ErrCommon
			case "hook":
				want = errors.New(in.Password)
				policy.Check = func(context.Context, string) error { return want }
			case "bcrypt":
				f.Verification.Passwords = f.Hasher(t, password.Config{WriteBcrypt: true})
				in.Username = f.Input.Username
				in.Password = strings.Repeat("x", overBcrypt)
				want = password.ErrTooLong
			}
			p, err := password.NewPolicy(policy)
			registrationtest.Must(t, err)
			f.Verification.Policy = p
			s := f.NewVerification(t, nil)
			err = s.Verify(t.Context(), in)
			registrationtest.WantError(t, err, want)
			if err.Error() != want.Error() {
				t.Fatal("password error wrapped")
			}
			if kind == "hook" {
				if !errors.Is(want, err) {
					t.Fatal("policy error replaced")
				}
				f.Expect(t)
			} else {
				f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, badPassword, 0))
			}
			f.Starts(t, 0)
			matches(t, f, before)
		})
	}
}

func TestShouldRejectReservedNames(t *testing.T) {
	for _, state := range []string{registrationtest.Verified, registrationtest.Deleted} {
		t.Run("should reserve name of "+state+" user", func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, f.Input, state)
			v := registrationtest.Other()
			raw := f.Seed(t, v, link)
			in := registrationtest.CredentialsInput(raw, v)
			in.Username = upperUser
			refusal(t, f, in, registration.ErrUsernameTaken, registrationtest.Taken)
		})
	}
}

func TestShouldRetryVerification(t *testing.T) {
	for _, reason := range []string{invalidName, badPassword, registrationtest.Taken} {
		t.Run("should create account after "+reason, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, f.Input, registrationtest.Verified)
			v := registrationtest.Other()
			raw := f.Seed(t, v, link)
			in := registrationtest.CredentialsInput(raw, v)
			bad := in
			want := registration.ErrUsernameTaken
			switch reason {
			case invalidName:
				bad.Username, want = shortName, registration.ErrInvalidUsername
			case badPassword:
				bad.Password, want = shortPassword, password.ErrTooShort
			default:
				bad.Username = upperUser
			}
			refusal(t, f, bad, want, reason)
			before := f.Read(t)
			s := f.NewVerification(t, nil)
			err := s.Verify(t.Context(), in)
			registrationtest.Must(t, err)
			f.Starts(t, 1)
			event := created(t, f, before, v, false)
			f.Expect(t, event)
		})
	}
}

func TestShouldReserveOneName(t *testing.T) {
	f := registrationtest.NewFixture(t)
	a, b := f.Input, registrationtest.Other()
	left := f.Seed(t, a, link)
	right := f.Seed(t, b, link)
	want := f.Read(t)
	for i := range want.Tokens {
		want.Tokens[i].Attempts++
	}
	a.Username, b.Username = "reader", "READER"
	first := registrationtest.Verify(registrationtest.CredentialsInput(left, a))
	second := registrationtest.Verify(registrationtest.CredentialsInput(right, b))
	results := f.Pair(t, first, second, registrationtest.Together)
	if results[0].Err != nil {
		a = b
		results[0], results[1] = results[1], results[0]
	}
	registrationtest.Must(t, results[0].Err)
	registrationtest.WantError(t, results[1].Err, registration.ErrUsernameTaken)
	f.Starts(t, registrationtest.Contenders)
	event := created(t, f, want, a, false)
	f.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, registrationtest.Taken, 0))
}

func clonedServices(t *testing.T, f *registrationtest.Fixture) (*signup.Service, *verification.Service) {
	t.Helper()
	key := bytes.Clone(f.Signup.TokenHashKey)
	keys := slices.Clone(f.Signup.TokenSealKeys)
	for i, k := range keys {
		keys[i] = bytes.Clone(k)
	}
	issuer, err := signup.NewService(f.Signup)
	registrationtest.Must(t, err)
	verifier, err := verification.NewService(f.Verification)
	registrationtest.Must(t, err)
	if !bytes.Equal(key, f.Signup.TokenHashKey) || !bytes.Equal(key, f.Verification.TokenHashKey) || !slices.EqualFunc(keys, f.Signup.TokenSealKeys, bytes.Equal) {
		t.Fatal("constructor changed caller keys")
	}
	clear(f.Signup.TokenHashKey)
	clear(f.Verification.TokenHashKey)
	for _, k := range f.Signup.TokenSealKeys {
		clear(k)
	}
	clear(f.Signup.TokenSealKeys)
	f.Signup.TokenHashKey, f.Verification.TokenHashKey = key, key
	f.Signup.TokenSealKeys = keys
	return issuer, verifier
}

func issue(t *testing.T, f *registrationtest.Fixture, s *signup.Service) string {
	t.Helper()
	before := f.Read(t)
	err := s.Register(t.Context(), f.Input.Email)
	registrationtest.Must(t, err)
	f.Starts(t, 0)
	saved := f.Issuance(t, before, f.Input)
	f.Expect(t, registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0))
	mail := saved.NewMail(t, before, len(before.Mail))
	return f.Raw(t, mail)
}

func TestShouldVerifyOnce(t *testing.T) {
	for _, tc := range []struct {
		title, name string
		latest      bool
	}{
		{"should create account with earlier link", "A.-", false},
		{"should create account with later link", strings.Repeat("A", maxName-1) + "_", true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			issuer, verifier := clonedServices(t, f)
			f.Seed(t, registrationtest.Other(), link)
			first := issue(t, f, issuer)
			f.Advance(secondIssue)
			second := issue(t, f, issuer)
			f.Advance(time.Second)
			if tc.latest {
				first = second
			}
			before := f.Read(t)
			in := f.Input
			in.Username = tc.name
			credentials := registrationtest.CredentialsInput(first, in)
			err := verifier.Verify(t.Context(), credentials)
			registrationtest.Must(t, err)
			f.Starts(t, 1)
			event := created(t, f, before, in, false)
			f.Expect(t, event)
		})
	}
	for _, tc := range []struct {
		title         string
		same, reverse bool
	}{
		{"should reject second caller on same link", true, false},
		{"should reject first caller on same link", true, true},
		{"should retire later link when earlier wins", false, false},
		{"should retire earlier link when later wins", false, true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			a, b := f.Input, registrationtest.Other()
			b.Email = a.Email
			first := f.Seed(t, a, link)
			f.Advance(secondIssue)
			second := f.Seed(t, b, link)
			f.Advance(time.Second)
			if tc.same {
				second = first
			}
			if tc.reverse {
				a, b = b, a
				first, second = second, first
			}
			before := f.Read(t)
			left := registrationtest.Verify(registrationtest.CredentialsInput(first, a))
			right := registrationtest.Verify(registrationtest.CredentialsInput(second, b))
			results := f.Pair(t, left, right, registrationtest.Blocked)
			registrationtest.Must(t, results[0].Err)
			registrationtest.WantError(t, results[1].Err, registration.ErrInvalidToken)
			f.Starts(t, registrationtest.Contenders)
			event := created(t, f, before, a, false)
			saved := f.Read(t)
			u := saved.User(t, a.Email)
			f.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, missing, u.ID))
		})
	}
}

func ownerLink(t *testing.T, f *registrationtest.Fixture, state string) string {
	t.Helper()
	f.Seed(t, f.Input, state)
	raw := rand.Text()
	h, err := opaquetoken.NewHasher(f.Verification.TokenHashKey)
	registrationtest.Must(t, err)
	ctx := t.Context()
	email := strings.ToLower(f.Input.Email)
	err = f.Verification.Store.InTransaction(ctx, func(tx registration.Tx) error {
		owner, err := tx.LockEmail(ctx, email)
		if err != nil {
			return err
		}
		if owner == nil {
			return errors.New("missing owner")
		}
		return tx.InsertVerification(ctx, email, h.Digest(raw), f.Now, f.Now.Add(registrationtest.Day))
	})
	registrationtest.Must(t, err)
	return raw
}

func TestShouldRefuseInvalidTokens(t *testing.T) {
	for size, reason := range map[int]string{0: "empty token", maxToken + 1: tooLong} {
		t.Run("should reject "+reason+" before lookup", func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			s := f.NewVerification(t, nil)
			f.Pool.Close()
			in := verification.VerifyInput{Token: strings.Repeat("x", size), Username: shortName, Password: shortPassword}
			err := s.Verify(t.Context(), in)
			registrationtest.WantError(t, err, registration.ErrInvalidToken)
			f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
			f.Starts(t, 0)
		})
	}
	for _, tc := range []struct {
		state, reason string
		age           time.Duration
	}{
		{"unknown", unavailable, 0}, {"used", unavailable, 0}, {"at expiry", registrationtest.Expired, registrationtest.Day}, {"past expiry", registrationtest.Expired, registrationtest.Day + time.Microsecond}, {registrationtest.Verified, unavailable, 0}, {registrationtest.Deleted, unavailable, 0},
	} {
		for label, taken := range map[string]bool{"invalid credentials": false, "reserved name": true} {
			t.Run("should reject "+tc.state+" token before "+label, func(t *testing.T) {
				f := registrationtest.NewFixture(t)
				v := registrationtest.Other()
				var raw string
				switch tc.state {
				case registrationtest.Verified, registrationtest.Deleted:
					raw = ownerLink(t, f, tc.state)
				case "used":
					raw = f.Seed(t, f.Input, registrationtest.Verified)
				default:
					f.Seed(t, f.Input, registrationtest.Verified)
					raw = strings.Repeat("x", maxToken)
					if tc.age != 0 {
						raw = f.Seed(t, v, link)
						f.Advance(tc.age)
					}
				}
				before := f.Read(t)
				if tc.age != 0 {
					before = attempted(t, f, raw)
				}
				in := verification.VerifyInput{Token: raw, Username: shortName, Password: shortPassword}
				if taken {
					in.Username, in.Password = upperUser, v.Password
				}
				store := &registrationtest.Store{}
				s := f.NewVerification(t, store)
				err := s.Verify(t.Context(), in)
				if store.CheckedUsername {
					t.Fatal("checked username for an invalid token")
				}
				registrationtest.WantError(t, err, registration.ErrInvalidToken)
				f.Starts(t, 0)
				f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, tc.reason, 0))
				matches(t, f, before)
			})
		}
	}
	t.Run("should reject link expiring after hashing", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		raw := f.Seed(t, f.Input, link)
		want := attempted(t, f, raw)
		store := &registrationtest.Store{BeforeTransaction: func(context.Context) error { f.Now = f.Now.Add(registrationtest.Day); return nil }}
		refuseLink(t, f, store, raw)
		f.Starts(t, 1)
		f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, registrationtest.Expired, 0))
		matches(t, f, want)
	})
	for title, late := range map[string]bool{"should reject owner before lock": false, "should map conflict after lock": true} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			raw := f.Seed(t, f.Input, link)
			want := attempted(t, f, raw)
			store := &registrationtest.Store{}
			steps := []string{registrationtest.EmailStep, registrationtest.VerificationStep}
			var id int64
			insertOwner := func() {
				user := postgresstoretest.User{Username: registrationtest.OtherName, Email: strings.ToLower(f.Input.Email), PasswordHash: rand.Text(), EmailVerified: true}
				id = postgresstoretest.InsertUser(t, f.Pool, user)
				saved := f.Read(t)
				want.Users = saved.Users
			}
			insert := func(context.Context) error { insertOwner(); return nil }
			if late {
				store.After = insert
				steps = append(steps, registrationtest.CreateStep)
			} else {
				store.BeforeTransaction = insert
			}
			refuseLink(t, f, store, raw)
			if id == 0 || !slices.Equal(store.Steps, steps) {
				t.Fatalf("owner=%d steps=%v", id, store.Steps)
			}
			if late {
				id = 0
			}
			f.Starts(t, 1)
			f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, "account exists", id))
			matches(t, f, want)
		})
	}
}

func refuseLink(t *testing.T, f *registrationtest.Fixture, store *registrationtest.Store, raw string) {
	t.Helper()
	s := f.NewVerification(t, store)
	in := registrationtest.CredentialsInput(raw, f.Input)
	err := s.Verify(t.Context(), in)
	registrationtest.WantError(t, err, registration.ErrInvalidToken)
}

func TestShouldPurgeExpiredLinks(t *testing.T) {
	for _, tc := range []struct {
		title string
		age   time.Duration
		prior int
		count int64
	}{
		{"should keep both before expiry", registrationtest.Day - time.Microsecond, 0, 0},
		{"should delete one at expiry", registrationtest.Day, 0, 1},
		{"should delete remaining link", registrationtest.Day, 1, 1},
		{"should return zero after final batch", registrationtest.Day, registrationtest.Contenders, 0},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Verification.PurgeBatch = 1
			f.Seed(t, f.Input, link)
			f.Seed(t, registrationtest.Other(), link)
			want := f.Read(t)
			f.Advance(tc.age)
			s := f.NewVerification(t, nil)
			for range tc.prior {
				n, err := s.PurgeExpired(t.Context())
				registrationtest.Must(t, err)
				if n != 1 {
					t.Fatalf("setup purge count=%d", n)
				}
				f.Expect(t, registrationtest.Purged(1))
			}
			for range tc.prior + int(tc.count) {
				i := 0
				if len(want.Tokens) > 1 && want.Tokens[1].Digest < want.Tokens[0].Digest {
					i = 1
				}
				want.Tokens = slices.Delete(want.Tokens, i, i+1)
			}
			f.Purge(t, tc.count, want)
		})
	}
}

func TestShouldProtectLiveLinks(t *testing.T) {
	for title, verify := range map[string]bool{"should purge only the expired link": false, "should create account with surviving link": true} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, f.Input, link)
			f.Advance(secondIssue)
			raw := f.Seed(t, f.Input, link)
			f.Advance(afterExpiry - secondIssue)
			want := f.Read(t)
			want.Tokens = want.Tokens[1:]
			f.Purge(t, 1, want)
			if !verify {
				return
			}
			s := f.NewVerification(t, nil)
			in := registrationtest.CredentialsInput(raw, f.Input)
			err := s.Verify(t.Context(), in)
			registrationtest.Must(t, err)
			f.Starts(t, 1)
			event := created(t, f, want, f.Input, false)
			f.Expect(t, event)
		})
	}
}

func TestShouldReturnStoreErrors(t *testing.T) {
	for title, purge := range map[string]bool{"should return closed pool on purge": true, "should return closed pool on verification": false} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			s := f.NewVerification(t, nil)
			f.Pool.Close()
			_, closedErr := f.Pool.Acquire(t.Context())
			if closedErr == nil {
				t.Fatal("pool still open")
			}
			var err error
			var n int64
			if purge {
				n, err = s.PurgeExpired(t.Context())
			} else {
				err = s.Verify(t.Context(), registrationtest.CredentialsInput(rand.Text(), f.Input))
			}
			registrationtest.WantError(t, err, closedErr)
			if n != 0 {
				t.Fatalf("purge count=%d", n)
			}
			f.Expect(t)
			f.Starts(t, 0)
		})
	}
	for field, q := range map[string]string{"username": registrationtest.RenameUsername, "digest": registrationtest.RenameDigest} {
		t.Run("should return missing "+field+" column", func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			raw := f.Seed(t, f.Input, link)
			in := registrationtest.CredentialsInput(raw, f.Input)
			s := f.NewVerification(t, nil)
			f.Exec(t, q)
			err := s.Verify(t.Context(), in)
			registrationtest.DatabaseError(t, err, registrationtest.ColumnCode)
			f.Starts(t, 0)
			f.Expect(t)
		})
	}
	t.Run("should return cancellation without deleting links", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Seed(t, f.Input, link)
		f.Advance(registrationtest.Day)
		before := f.Read(t)
		s := f.NewVerification(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		n, err := s.PurgeExpired(ctx)
		registrationtest.WantError(t, err, context.Canceled)
		if n != 0 {
			t.Fatalf("purge count=%d", n)
		}
		f.Expect(t)
		matches(t, f, before)
	})
}

func private(t *testing.T, f *registrationtest.Fixture, err error, secrets ...string) {
	t.Helper()
	text := f.Logs.String()
	if err != nil {
		text += err.Error()
	}
	keys := slices.Clone(f.Signup.TokenSealKeys)
	keys = append(keys, f.Verification.TokenHashKey)
	for _, k := range keys {
		secrets = append(secrets, hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), base64.RawURLEncoding.EncodeToString(k))
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatal("private input in log or error")
		}
	}
}

func TestShouldKeepInputsPrivate(t *testing.T) {
	const (
		redacted  = "[redacted]"
		message   = "private inputs"
		configKey = "config"
		inputKey  = "input"
		name      = "amberReader47"
	)
	t.Run("should redact credentials and keys on creation", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Input.Username = name
		raw := f.Seed(t, f.Input, link)
		before := f.Read(t)
		in := registrationtest.CredentialsInput(raw, f.Input)
		s := f.NewVerification(t, nil)
		f.Verification.Logger.InfoContext(t.Context(), message, slog.Any(configKey, f.Verification), slog.Any(inputKey, in))
		err := s.Verify(t.Context(), in)
		registrationtest.Must(t, err)
		f.Starts(t, 1)
		saved := f.Read(t)
		u := saved.User(t, f.Input.Email)
		private(t, f, nil, name, f.Input.Email, u.Email, in.Password, u.Hash, raw, before.Tokens[0].Digest)
		event := created(t, f, before, f.Input, false)
		f.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: redacted, inputKey: redacted}, event)
	})
	for _, reason := range []string{unavailable, tooLong, registrationtest.Expired, invalidName, registrationtest.Taken, badPassword} {
		t.Run("should hide inputs on "+reason, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			owner := f.Input
			owner.Username = name
			f.Seed(t, owner, registrationtest.Verified)
			v := registrationtest.Other()
			raw := f.Seed(t, v, link)
			in := registrationtest.CredentialsInput(raw, v)
			in.Username = name
			want := registration.ErrInvalidToken
			switch reason {
			case unavailable:
				in.Token = rand.Text()
			case tooLong:
				in.Token = strings.Repeat("x", maxToken+1)
			case registrationtest.Expired:
				f.Advance(registrationtest.Day)
			case invalidName:
				in.Username += " "
				want = registration.ErrInvalidUsername
			case registrationtest.Taken:
				want = registration.ErrUsernameTaken
			case badPassword:
				in.Password = shortPassword
				want = password.ErrTooShort
			}
			before := f.Read(t)
			if in.Token == raw {
				before = attempted(t, f, raw)
			}
			s := f.NewVerification(t, nil)
			err := s.Verify(t.Context(), in)
			registrationtest.WantError(t, err, want)
			h, hashErr := opaquetoken.NewHasher(f.Verification.TokenHashKey)
			registrationtest.Must(t, hashErr)
			private(t, f, err, name, in.Username, in.Password, owner.Email, owner.Password, before.Users[0].Email, before.Users[0].Hash, v.Email, v.Password, raw, in.Token, h.Digest(in.Token), before.Tokens[0].Digest)
			f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, reason, 0))
			f.Starts(t, 0)
			matches(t, f, before)
		})
	}
}

func TestShouldSerializeRegistrationWithVerification(t *testing.T) {
	for title, verifyFirst := range map[string]bool{"should delete both links after signup": false, "should queue only notice after verification": true} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			raw := f.Seed(t, f.Input, link)
			before := f.Read(t)
			f.Advance(registrationtest.Cooldown)
			first := registrationtest.Register(f.Input.Email)
			second := registrationtest.Verify(registrationtest.CredentialsInput(raw, f.Input))
			if verifyFirst {
				first, second = second, first
			}
			results := f.Pair(t, first, second, registrationtest.Blocked)
			registrationtest.Both(t, results)
			f.Starts(t, 1)
			event := created(t, f, before, f.Input, verifyFirst)
			signupEvent := registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0)
			if verifyFirst {
				saved := f.Read(t)
				signupEvent = registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.Queued, saved.Users[0].ID)
			}
			f.Expect(t, event, signupEvent)
		})
	}
}

func await(done <-chan struct{}) func(context.Context) error {
	return func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return nil
		}
	}
}

func release(done chan struct{}) func(context.Context) error {
	return func(context.Context) error { close(done); return nil }
}

func TestShouldSerializePurgeWithRegistration(t *testing.T) {
	for title, purgeFirst := range map[string]bool{"should issue fresh link after purge": true, "should retain fresh link during purge": false} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, f.Input, link)
			before := f.Read(t)
			before.Tokens = nil
			f.Advance(afterExpiry)
			writer, cleaner := &registrationtest.Store{}, &registrationtest.Store{}
			done := make(chan struct{}, 1)
			if purgeFirst {
				writer.BeforeTransaction = await(done)
				cleaner.AfterPurge = release(done)
			} else {
				writer.Done = done
				cleaner.BeforePurge = await(done)
			}
			issuer := f.NewSignup(t, writer)
			verifier := f.NewVerification(t, cleaner)
			write := func(ctx context.Context) (int64, error) { return 0, issuer.Register(ctx, f.Input.Email) }
			results := registrationtest.Race(t, write, verifier.PurgeExpired, func(context.Context, <-chan registrationtest.Answer) {})
			registrationtest.Both(t, results)
			if results[1].Count != 1 {
				t.Fatalf("purged %d links", results[1].Count)
			}
			f.Starts(t, 0)
			f.Expect(t, registrationtest.Purged(1), registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0))
			f.Issuance(t, before, f.Input)
		})
	}
}

func purgeRace(t *testing.T, f *registrationtest.Fixture, in verification.VerifyInput, expiring, purgeFirst bool) [registrationtest.Contenders]registrationtest.Answer {
	t.Helper()
	writer, cleaner := &registrationtest.Store{}, &registrationtest.Store{}
	ready, done := make(chan struct{}), make(chan struct{})
	now := f.Now
	cutoff := now
	if expiring {
		cutoff = now.Add(registrationtest.Day)
	}
	f.Verification.Now = func() time.Time { return cutoff }
	purger := f.NewVerification(t, cleaner)
	ctx, cancel := context.WithTimeout(t.Context(), registrationtest.RaceTimeout)
	defer cancel()
	locked := false
	writer.BeforeTransaction = func(context.Context) error {
		now = cutoff
		if purgeFirst {
			close(ready)
		}
		return nil
	}
	cleaner.BeforePurge = await(ready)
	cleaner.AfterPurge = release(done)
	if purgeFirst {
		writer.Before = await(done)
	} else {
		writer.After = func(context.Context) error { locked = true; return nil }
	}
	f.Verification.Now = func() time.Time {
		if expiring && locked {
			locked = false
			close(ready)
			select {
			case <-done:
			case <-ctx.Done():
			}
		}
		return now
	}
	s := f.NewVerification(t, writer)
	verify := func(ctx context.Context) (int64, error) {
		err := s.Verify(ctx, in)
		if !expiring && !purgeFirst {
			close(ready)
		}
		return 0, err
	}
	results := registrationtest.Race(t, verify, purger.PurgeExpired, func(context.Context, <-chan registrationtest.Answer) {})
	registrationtest.Must(t, ctx.Err())
	return results
}

func TestShouldSerializePurgeWithVerification(t *testing.T) {
	for _, tc := range []struct {
		title                string
		expiring, purgeFirst bool
		count                int64
		reason               string
	}{
		{"should reject expiring link removed by purge", true, true, 1, missing},
		{"should skip locked expiring link", true, false, 0, registrationtest.Expired},
		{"should create account after purging older link", false, true, 1, ""},
		{"should purge nothing after account creation", false, false, 0, ""},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			raw := f.Seed(t, f.Input, link)
			if !tc.expiring {
				f.Advance(secondIssue)
				raw = f.Seed(t, f.Input, link)
				f.Advance(afterExpiry - secondIssue)
			}
			want := attempted(t, f, raw)
			in := registrationtest.CredentialsInput(raw, f.Input)
			results := purgeRace(t, f, in, tc.expiring, tc.purgeFirst)
			registrationtest.Must(t, results[1].Err)
			if results[1].Count != tc.count {
				t.Fatalf("purge count=%d want %d", results[1].Count, tc.count)
			}
			f.Starts(t, 1)
			if tc.expiring {
				registrationtest.WantError(t, results[0].Err, registration.ErrInvalidToken)
				if tc.purgeFirst {
					want.Tokens = nil
				}
				matches(t, f, want)
				f.Expect(t, registrationtest.Purged(tc.count), registrationtest.Refused(registrationtest.VerificationBad, tc.reason, 0))
				return
			}
			registrationtest.Must(t, results[0].Err)
			event := created(t, f, want, f.Input, false)
			f.Expect(t, registrationtest.Purged(tc.count), event)
		})
	}
}

func TestShouldLimitVerifyAttempts(t *testing.T) {
	const (
		limit        = 3
		lowerLimit   = 1
		defaultLimit = 10
		exhausted    = "attempts used"
	)
	t.Run("should honor the last granted attempt", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Verification.MaxVerifyAttempts = lowerLimit
		raw := f.Seed(t, f.Input, link)
		in := registrationtest.CredentialsInput(raw, f.Input)
		want := f.Read(t)
		second := f.NewVerification(t, nil)
		var refused error
		store := &registrationtest.Store{BeforeTransaction: func(ctx context.Context) error {
			refused = second.Verify(ctx, in)
			return nil
		}}
		first := f.NewVerification(t, store)
		err := first.Verify(t.Context(), in)
		registrationtest.WantError(t, refused, registration.ErrInvalidToken)
		registrationtest.Must(t, err)
		event := created(t, f, want, f.Input, false)
		f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0), event)
	})
	for _, tc := range []struct {
		title                string
		cap, prior           int
		other, reject, lower bool
	}{
		{"should reject used up link", limit, limit, false, true, false},
		{"should reject a used up link after a lower limit", limit, limit, false, true, true},
		{"should cap attempts on fifth call", limit, limit + 1, false, true, false},
		{"should accept last attempt", limit, limit - 1, false, false, false},
		{"should accept other link after exhaustion", limit, limit, true, false, false},
		{"should accept tenth attempt by default", 0, defaultLimit - 1, false, false, false},
	} {
		t.Run(tc.title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Verification.MaxVerifyAttempts = tc.cap
			f.Seed(t, f.Input, registrationtest.Verified)
			v := registrationtest.Other()
			raw := f.Seed(t, v, link)
			in := registrationtest.CredentialsInput(raw, v)
			if tc.other {
				f.Advance(secondIssue)
				in.Token = f.Seed(t, v, link)
			}
			bad := registrationtest.CredentialsInput(raw, v)
			bad.Username = upperUser
			for range min(tc.prior, cmp.Or(tc.cap, defaultLimit)) {
				refusal(t, f, bad, registration.ErrUsernameTaken, registrationtest.Taken)
			}
			if tc.prior == limit+1 {
				refusal(t, f, in, registration.ErrInvalidToken, exhausted)
			}
			want := f.Read(t)
			s := f.NewVerification(t, nil)
			if tc.lower {
				f.Verification.MaxVerifyAttempts = lowerLimit
				lower := f.NewVerification(t, nil)
				lowerErr := lower.Verify(t.Context(), in)
				registrationtest.WantError(t, lowerErr, registration.ErrInvalidToken)
				f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0))
			}
			err := s.Verify(t.Context(), in)
			if tc.reject {
				registrationtest.WantError(t, err, registration.ErrInvalidToken)
				f.Starts(t, 0)
				want.Tokens[0].Attempts = limit + 1
				matches(t, f, want)
				f.Expect(t, registrationtest.Refused(registrationtest.VerificationBad, exhausted, 0))
				return
			}
			registrationtest.Must(t, err)
			f.Starts(t, 1)
			event := created(t, f, want, v, false)
			f.Expect(t, event)
		})
	}
}
