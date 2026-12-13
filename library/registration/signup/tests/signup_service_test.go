package signuptests

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
)

const (
	maxLocal      = 64
	maxLabel      = 63
	lastLabel     = 61
	defaultWait   = 250 * time.Millisecond
	customWait    = 40 * time.Millisecond
	cancelDelay   = 20 * time.Millisecond
	responseLimit = time.Second
)

const (
	fresh    = "fresh"
	closed   = "closed"
	rejected = "rejected"
)

func TestShouldRejectInvalidSettings(t *testing.T) {
	f := registrationtest.NewFixture(t)
	reject := func(c signup.Config, want string) {
		t.Helper()
		s, err := signup.NewService(c)
		if s != nil || err == nil || err.Error() != want {
			t.Fatalf("NewService returned service=%t, error=%v, want nil and %q", s != nil, err, want)
		}
	}
	c := f.Signup
	c.Store = nil
	reject(c, "signup: missing registration store")
	c = f.Signup

	c.TokenHashKey = c.TokenHashKey[:opaquetoken.MinKeyBytes-1]
	reject(c, "opaquetoken: key requires 32 bytes or more")
	c = f.Signup
	c.TokenSealKeys = nil
	reject(c, "opaquetoken: seal key list is empty")
	c.TokenSealKeys = [][]byte{f.Signup.TokenSealKeys[0], f.Signup.TokenSealKeys[1][:opaquetoken.SealKeyBytes-1]}
	reject(c, "opaquetoken: seal key requires exactly 32 bytes")
	c = f.Signup
	c.TokenLifetime = time.Second
	reject(c, "signup: TokenLifetime requires at least LinkCooldown")
	c = f.Signup
	for name, field := range map[string]*time.Duration{"TokenLifetime": &c.TokenLifetime, "LinkCooldown": &c.LinkCooldown, "NoticeCooldown": &c.NoticeCooldown, "MinDuration": &c.MinDuration} {
		floor, unit := time.Second, "second"
		if field == &c.MinDuration {
			floor, unit = time.Millisecond, "millisecond"
		}
		for _, d := range []time.Duration{-floor, floor - time.Nanosecond} {
			*field = d
			reject(c, "signup: "+name+" requires at least one "+unit)
		}
		*field = floor
	}
	s, err := signup.NewService(c)
	registrationtest.Must(t, err)
	if s == nil {
		t.Fatal("nil service at minima")
	}
	f.Expect(t)
}

func TestShouldRejectUninitializedService(t *testing.T) {
	for _, s := range []*signup.Service{nil, {}} {
		start := time.Now()
		err := s.Register(t.Context(), registrationtest.UserEmail)
		registrationtest.WantError(t, err, registration.ErrUninitialized)
		if err.Error() != "registration: uninitialized service" || time.Since(start) >= defaultWait {
			t.Fatalf("unexpected guard response: %v", err)
		}
	}
}

func sample() time.Time {
	now := time.Now()
	utc := now.UTC()
	return utc.Truncate(time.Microsecond)
}

func TestShouldUseDefaults(t *testing.T) {
	f := registrationtest.NewFixture(t)
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(f.Signup.Logger)
	f.Signup.Now, f.Signup.Logger = nil, nil
	s := f.NewSignup(t, nil)
	start := sample()

	err := s.Register(t.Context(), f.Input.Email)
	end := sample()

	registrationtest.Must(t, err)
	f.Starts(t, 0)
	saved := f.Read(t)
	if len(saved.Tokens) != 1 {
		t.Fatal("expected one verification link")
	}
	at := saved.Tokens[0].Issued
	if at.Before(start) || at.After(end) {
		t.Fatalf("issue outside clock samples: %v", at)
	}
	f.Now = at
	f.Issuance(t, registrationtest.Snapshot{}, f.Input)
	f.Expect(t, accepted(registrationtest.LinkQueued, 0))
}

func accepted(outcome string, id int64) registrationtest.Line {
	return registrationtest.Accepted(registrationtest.RegistrationOK, outcome, id)
}

func longestEmail() string {
	label := strings.Repeat("B", maxLabel)
	return strings.Repeat("A", maxLocal) + "@" + label + "." + label + "." + strings.Repeat("B", lastLabel)
}

func TestShouldRejectInvalidInput(t *testing.T) {
	f := registrationtest.NewFixture(t)
	s := f.NewSignup(t, nil)
	emails := []string{"", " user@example.com", "user@example.com ", "User <user@example.com>", `"user"@example.com`, "u@a.co,v@b.co", "u@@a.co", ".u@a.co", "u..r@a.co", "u.@a.co", "\xff@a.co", "u@a.co\u00a0", "u\u200br@a.co", "Ⱥ@a.co", strings.Repeat("a", maxLocal+1) + "@a.co", "u@" + strings.Repeat("b", maxLabel+1) + ".co", longestEmail() + "B"}
	for _, domain := range []string{"localhost", "a_b.co", "-a.co", "a-.co", "[127.0.0.1]", "[IPv6:2001:db8::1]"} {
		emails = append(emails, "u@"+domain)
	}

	for _, email := range emails {
		err := s.Register(t.Context(), email)
		registrationtest.WantError(t, err, registration.ErrInvalidEmail)
		f.Expect(t, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
	}
	f.Starts(t, 0)
	saved := f.Read(t)
	saved.Matches(t, registrationtest.Snapshot{})
}

func TestShouldQueueVerification(t *testing.T) {
	const fraction = time.Microsecond - time.Nanosecond
	for title, email := range map[string]string{"should queue the longest address": longestEmail(), "should queue a tagged address": "a+b@a-b.co"} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Input.Email = email
			f.Advance(fraction)
			store := &registrationtest.Store{}
			s := f.NewSignup(t, store)

			err := s.Register(t.Context(), email)

			registrationtest.Must(t, err)
			if ticks := f.Ticks.Load(); ticks != 1 {
				t.Fatalf("clock reads = %d", ticks)
			}
			if len(store.Tokens) != 1 || store.Tokens[0] != "" {
				t.Fatal("expected one enqueue without plaintext")
			}
			f.Starts(t, 0)
			saved := f.Issuance(t, registrationtest.Snapshot{}, f.Input)
			f.Expect(t, accepted(registrationtest.LinkQueued, 0))
			m := saved.Mail[0]
			sealer, err := opaquetoken.NewSealer(f.Signup.TokenSealKeys)
			registrationtest.Must(t, err)
			raw, err := sealer.Open(m.SealedToken, m.Kind+"\n"+m.Recipient)
			registrationtest.Must(t, err)
			if raw == "" || bytes.Contains(m.SealedToken, []byte(raw)) || strings.Contains(m.Kind+m.Recipient+saved.Tokens[0].Digest, raw) {
				t.Fatal("invalid verification token storage")
			}
			for name, binding := range map[string]string{"should refuse another kind": outbox.KindSignupAttempt + "\n" + m.Recipient, "should refuse another recipient": m.Kind + "\n" + registrationtest.OtherEmail} {
				t.Run(name, func(t *testing.T) {
					_, err := sealer.Open(m.SealedToken, binding)
					registrationtest.WantError(t, err, opaquetoken.ErrSealInvalid)
				})
			}
		})
	}
}

func seedNotice(t *testing.T, f *registrationtest.Fixture) {
	t.Helper()
	oneSignup(t, f, registrationtest.Queued)
	f.Advance(0)
}

func checkSignup(t *testing.T, f *registrationtest.Fixture, before registrationtest.Snapshot, outcome string) {
	t.Helper()
	f.Starts(t, 0)
	var id int64
	if len(before.Users) > 0 {
		id = before.Users[0].ID
	}
	f.Expect(t, accepted(outcome, id))
	switch outcome {
	case registrationtest.LinkQueued:
		f.Issuance(t, before, f.Input)
	case registrationtest.Queued:
		f.Notice(t, before)
	default:
		saved := f.Read(t)
		saved.Matches(t, before)
	}
}

func oneSignup(t *testing.T, f *registrationtest.Fixture, outcome string) {
	t.Helper()
	before := f.Read(t)
	s := f.NewSignup(t, nil)

	err := s.Register(t.Context(), f.Input.Email)

	registrationtest.Must(t, err)
	checkSignup(t, f, before, outcome)
}

func TestShouldLimitSignupNotices(t *testing.T) {
	t.Run("should queue one concurrent notice", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Seed(t, f.Input, registrationtest.Verified)
		f.Advance(time.Second)
		before := f.Read(t)
		id := before.Users[0].ID
		op := registrationtest.Register(f.Input.Email)

		results := f.Pair(t, op, op, registrationtest.Together)

		registrationtest.Both(t, results)
		f.Starts(t, 0)
		f.Expect(t, accepted(registrationtest.Queued, id), accepted(registrationtest.Limited, id))
		f.Notice(t, before)
	})
	for _, tc := range []struct {
		name    string
		delay   time.Duration
		outcome string
	}{
		{"should skip before one day", registrationtest.Day - time.Microsecond, registrationtest.Limited},
		{"should queue after one day", registrationtest.Day, registrationtest.Queued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Seed(t, f.Input, registrationtest.Verified)
			f.Advance(time.Second)
			seedNotice(t, f)
			f.Advance(tc.delay)
			oneSignup(t, f, tc.outcome)
		})
	}
}

func TestShouldIgnoreDeletedAccounts(t *testing.T) {
	f := registrationtest.NewFixture(t)
	f.Seed(t, f.Input, registrationtest.Deleted)
	f.Advance(registrationtest.Cooldown)
	oneSignup(t, f, registrationtest.Ignored)
}

func pairLinks(t *testing.T, f *registrationtest.Fixture, order string) {
	t.Helper()
	before := f.Read(t)
	first := registrationtest.Register(strings.ToLower(f.Input.Email))
	second := registrationtest.Register(strings.ToUpper(f.Input.Email))

	results := f.Pair(t, first, second, order)

	registrationtest.Both(t, results)
	f.Starts(t, 0)
	f.Expect(t, accepted(registrationtest.LinkQueued, 0), accepted(registrationtest.Early, 0))
	f.Issuance(t, before, f.Input)
}

func TestShouldSerializeRegistrations(t *testing.T) {
	for _, order := range []string{registrationtest.OrderedLocks, registrationtest.Together} {
		t.Run("should issue one link when "+order, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			pairLinks(t, f, order)
		})
	}
}

func TestShouldLimitLinks(t *testing.T) {
	t.Run("should skip before one minute", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Seed(t, f.Input, registrationtest.LinkQueued)
		f.Advance(registrationtest.Cooldown - time.Microsecond)
		f.Input.Email = strings.ToUpper(f.Input.Email)
		oneSignup(t, f, registrationtest.Early)
	})
	t.Run("should retain both links at one minute", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Seed(t, f.Input, registrationtest.LinkQueued)
		f.Advance(registrationtest.Cooldown)
		pairLinks(t, f, registrationtest.Together)
	})
}

func seedState(t *testing.T, f *registrationtest.Fixture, state string) {
	t.Helper()
	switch state {
	case registrationtest.Ignored:
		f.Seed(t, f.Input, registrationtest.Deleted)
	case registrationtest.Early:
		f.Seed(t, f.Input, registrationtest.LinkQueued)
	case registrationtest.Queued, registrationtest.Limited:
		f.Seed(t, f.Input, registrationtest.Verified)
		if state == registrationtest.Limited {
			seedNotice(t, f)
		}
	case rejected:
		f.Exec(t, registrationtest.RefuseMessage)
	}
	f.Advance(time.Second)
}

func timedSignup(t *testing.T, minimum time.Duration, state string) {
	t.Helper()
	f := registrationtest.NewFixture(t)
	seedState(t, f, state)
	before := f.Read(t)
	f.Signup.MinDuration = minimum
	s := f.NewSignup(t, nil)
	var poolErr error
	if state == closed {
		f.Pool.Close()
		poolErr = f.Pool.Ping(t.Context())
	}
	floor := minimum
	if floor == 0 {
		floor = defaultWait
	}

	start := time.Now()
	err := s.Register(t.Context(), f.Input.Email)
	elapsed := time.Since(start)

	if elapsed < floor {
		t.Fatalf("registration took %s, want at least %s", elapsed, floor)
	}
	switch state {
	case closed:
		registrationtest.WantError(t, err, poolErr)
	case rejected:
		registrationtest.DatabaseError(t, err, registrationtest.CheckCode)
		saved := f.Read(t)
		saved.Matches(t, before)
	default:
		registrationtest.Must(t, err)
		checkSignup(t, f, before, state)
		return
	}
	f.Starts(t, 0)
	f.Expect(t)
}

func cancelSignup(t *testing.T) {
	t.Helper()
	f := registrationtest.NewFixture(t)
	f.Signup.MinDuration = registrationtest.RaceTimeout
	store := &registrationtest.Store{Done: make(chan struct{}, 1)}
	s := f.NewSignup(t, store)
	ctx, cancel := context.WithTimeout(t.Context(), registrationtest.RaceTimeout)
	done := make(chan error, 1)
	var worker sync.WaitGroup
	t.Cleanup(func() { cancel(); worker.Wait() })
	worker.Go(func() { done <- s.Register(ctx, f.Input.Email) })
	select {
	case <-store.Done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-time.After(cancelDelay):
	case err := <-done:
		t.Fatalf("returned before cancellation: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		registrationtest.WantError(t, err, context.Canceled)
	case <-time.After(responseLimit):
		t.Fatal("registration ignored cancellation")
	}
	worker.Wait()
	f.Expect(t)
	f.Starts(t, 0)
	f.Issuance(t, registrationtest.Snapshot{}, f.Input)
}

func TestShouldBoundRegistrationTime(t *testing.T) {
	for _, minimum := range []time.Duration{0, customWait} {
		for state, title := range map[string]string{
			registrationtest.LinkQueued: "should delay new links",
			registrationtest.Queued:     "should delay owner notices",
			registrationtest.Ignored:    "should delay deleted accounts",
			registrationtest.Early:      "should delay link cooldowns",
			registrationtest.Limited:    "should delay notice cooldowns",
			closed:                      "should delay closed pool errors",
			rejected:                    "should delay rejected mail",
		} {
			t.Run(title+"/"+minimum.String(), func(t *testing.T) { timedSignup(t, minimum, state) })
		}
	}
	t.Run("should stop waiting on cancellation", cancelSignup)
	t.Run("should refuse malformed addresses immediately", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Signup.MinDuration = registrationtest.RaceTimeout
		s := f.NewSignup(t, nil)
		start := time.Now()
		err := s.Register(t.Context(), "")
		if time.Since(start) >= responseLimit {
			t.Fatal("invalid address waited")
		}
		registrationtest.WantError(t, err, registration.ErrInvalidEmail)
		f.Expect(t, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
		f.Starts(t, 0)
		saved := f.Read(t)
		saved.Matches(t, registrationtest.Snapshot{})
	})
	const fast = 10 * time.Millisecond
	const slow = 60 * time.Millisecond
	for _, tc := range []struct {
		name        string
		delay, want time.Duration
	}{
		{"should wait only the remaining time", fast, customWait},
		{"should return immediately after slow failures", slow, slow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			f.Signup.MinDuration = customWait
			fault := errors.New("transaction unavailable")
			store := &registrationtest.Store{BeforeTransaction: func(context.Context) error { time.Sleep(tc.delay); return fault }}
			s := f.NewSignup(t, store)
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				err := s.Register(t.Context(), f.Input.Email)
				elapsed := time.Since(start)
				registrationtest.WantError(t, err, fault)
				if elapsed != tc.want {
					t.Fatalf("registration took %s, want %s", elapsed, tc.want)
				}
			})
			f.Starts(t, 0)
			f.Expect(t)
			saved := f.Read(t)
			saved.Matches(t, registrationtest.Snapshot{})
		})
	}
}

func TestShouldApplyCustomDurations(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		delay       time.Duration
		outcome     string
	}{
		{"should skip links after one second", registrationtest.LinkQueued, time.Second, registrationtest.Early},
		{"should queue links after two seconds", registrationtest.LinkQueued, registrationtest.ShortLink, registrationtest.LinkQueued},
		{"should skip notices after two seconds", registrationtest.Verified, registrationtest.ShortNotice - time.Second, registrationtest.Limited},
		{"should queue notices after three seconds", registrationtest.Verified, registrationtest.ShortNotice, registrationtest.Queued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := registrationtest.Custom(t)
			f.Seed(t, f.Input, tc.state)
			if tc.state == registrationtest.Verified {
				seedNotice(t, f)
			}
			f.Advance(tc.delay)
			oneSignup(t, f, tc.outcome)
		})
	}
}

func TestShouldRollBackRejectedMail(t *testing.T) {
	for state, title := range map[string]string{fresh: "should roll back the first link", registrationtest.LinkQueued: "should roll back the second link", registrationtest.Verified: "should roll back the notice"} {
		t.Run(title, func(t *testing.T) {
			f := registrationtest.NewFixture(t)
			if state != fresh {
				f.Seed(t, f.Input, state)
				f.Advance(registrationtest.Cooldown + time.Second)
			}
			before := f.Read(t)
			f.Exec(t, registrationtest.RefuseMessage)
			s := f.NewSignup(t, nil)

			err := s.Register(t.Context(), f.Input.Email)

			registrationtest.DatabaseError(t, err, registrationtest.CheckCode)
			saved := f.Read(t)
			saved.Matches(t, before)
			f.Starts(t, 0)
			f.Expect(t)
		})
	}
}

func TestShouldReturnStoreErrors(t *testing.T) {
	t.Run("should return the closed pool error", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		s := f.NewSignup(t, nil)
		f.Pool.Close()
		want := f.Pool.Ping(t.Context())

		err := s.Register(t.Context(), f.Input.Email)

		registrationtest.WantError(t, err, want)
		f.Starts(t, 0)
		f.Expect(t)
	})
	t.Run("should return the owner lookup error", func(t *testing.T) {
		f := registrationtest.NewFixture(t)
		f.Exec(t, registrationtest.RenameNotice)
		s := f.NewSignup(t, nil)

		err := s.Register(t.Context(), f.Input.Email)

		registrationtest.DatabaseError(t, err, registrationtest.ColumnCode)
		f.Starts(t, 0)
		f.Expect(t)
	})
}

func TestShouldKeepInputsPrivate(t *testing.T) {
	const message = "private inputs"
	const configKey = "config"
	f := registrationtest.NewFixture(t)
	f.Input.Username = "amberReader47"
	raw := f.Seed(t, f.Input, registrationtest.LinkQueued)
	links := f.Read(t)
	v := f.NewVerification(t, nil)
	in := registrationtest.CredentialsInput(raw, f.Input)
	err := v.Verify(t.Context(), in)
	registrationtest.Must(t, err)
	f.Starts(t, 1)
	before := f.Read(t)
	u := before.User(t, f.Input.Email)
	f.Expect(t, registrationtest.Accepted(registrationtest.VerificationOK, registrationtest.Created, u.ID))
	f.Advance(0)
	s := f.NewSignup(t, nil)
	invalid := " " + f.Input.Email
	f.Signup.Logger.InfoContext(t.Context(), message, slog.Any(configKey, f.Signup))

	err = s.Register(t.Context(), invalid)

	registrationtest.WantError(t, err, registration.ErrInvalidEmail)
	secrets := []string{f.Input.Username, invalid, f.Input.Email, u.Email, f.Input.Password, raw, u.Hash, links.Tokens[0].Digest}
	keys := append([][]byte{f.Signup.TokenHashKey}, f.Signup.TokenSealKeys...)
	for _, key := range keys {
		secrets = append(secrets, hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key))
	}
	records := f.Records(t)
	logs := fmt.Sprint(records)
	for _, secret := range secrets {
		if strings.Contains(logs, secret) || strings.Contains(err.Error(), secret) {
			t.Fatal("private input in refusal")
		}
	}
	f.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: "[redacted]"}, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
	f.Starts(t, 0)
	saved := f.Read(t)
	saved.Matches(t, before)
}
