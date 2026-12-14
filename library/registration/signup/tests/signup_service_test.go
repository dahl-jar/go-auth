package signuptests

import (
	"context"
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

func TestShouldRejectInvalidSettings(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	for _, tc := range invalidSettings(fixture.Signup) {
		t.Run("should reject "+tc.name, func(t *testing.T) {
			config := tc.config

			service, err := signup.NewService(config)

			wantRejectedSettings(t, service, err, tc.reason)
			fixture.Expect(t)
		})
	}
}

func TestShouldAcceptMinimumSettings(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	config := minimumSettings(fixture.Signup)

	service, err := signup.NewService(config)

	registrationtest.Must(t, err)
	if service == nil {
		t.Fatal("nil service at minima")
	}
	fixture.Expect(t)
}

func TestShouldRejectUninitializedService(t *testing.T) {
	for name, service := range map[string]*signup.Service{"nil": nil, "empty": {}} {
		t.Run("should reject "+name+" service", func(t *testing.T) {
			start := time.Now()

			err := service.Register(t.Context(), registrationtest.UserEmail)

			registrationtest.WantError(t, err, registration.ErrUninitialized)
			if err.Error() != "registration: uninitialized service" || time.Since(start) >= defaultWait {
				t.Fatalf("unexpected guard response: %v", err)
			}
		})
	}
}

func TestShouldUseDefaults(t *testing.T) {
	fixture, service := defaultSignup(t)
	start := sample()

	err := service.Register(t.Context(), fixture.Input.Email)

	wantDefaultIssuance(t, fixture, err, start, sample())
}

func TestShouldRejectInvalidInput(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	service := fixture.NewSignup(t, nil)
	for i, email := range invalidEmails(t) {
		t.Run(fmt.Sprintf("should reject address %d", i), func(t *testing.T) {
			ctx := t.Context()

			err := service.Register(ctx, email)

			wantInvalidEmail(t, fixture, err)
		})
	}
}

func TestShouldQueueVerification(t *testing.T) {
	for title, email := range map[string]string{"should queue the longest address": longestEmail(), "should queue a tagged address": signupInputs(t).TaggedEmail} {
		t.Run(title, func(t *testing.T) {
			fixture, store, service := verificationSignup(t, email)

			err := service.Register(t.Context(), email)

			saved := wantQueuedVerification(t, fixture, store, err)
			mail := saved.Mail[0]
			sealer, err := opaquetoken.NewSealer(fixture.Signup.TokenSealKeys)
			registrationtest.Must(t, err)
			t.Run("should bind the token to its kind and recipient", func(t *testing.T) {
				binding := mail.Kind + "\n" + mail.Recipient

				tokenValue, err := sealer.Open(mail.SealedToken, binding)

				registrationtest.Must(t, err)
				wantPrivateToken(t, saved, tokenValue)
			})
			for name, binding := range map[string]string{"should refuse another kind": outbox.KindSignupAttempt + "\n" + mail.Recipient, "should refuse another recipient": mail.Kind + "\n" + registrationtest.OtherEmail} {
				t.Run(name, func(t *testing.T) {
					sealedToken := mail.SealedToken

					_, err := sealer.Open(sealedToken, binding)

					registrationtest.WantError(t, err, opaquetoken.ErrSealInvalid)
				})
			}
		})
	}
}

func TestShouldLimitSignupNotices(t *testing.T) {
	t.Run("should queue one concurrent notice", func(t *testing.T) {
		fixture := verifiedFixture(t)
		before := fixture.Read(t)
		userID := before.Users[0].ID
		operation := registrationtest.Register(fixture.Input.Email)

		results := fixture.Pair(t, operation, operation, registrationtest.Together)

		registrationtest.Both(t, results)
		fixture.Starts(t, 0)
		fixture.Expect(t, accepted(registrationtest.Queued, userID), accepted(registrationtest.Limited, userID))
		fixture.Notice(t, before)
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
			fixture := verifiedFixture(t)
			seedNotice(t, fixture)
			fixture.Advance(tc.delay)
			before := fixture.Read(t)
			service := fixture.NewSignup(t, nil)

			err := service.Register(t.Context(), fixture.Input.Email)

			wantSignup(t, fixture, before, tc.outcome, err)
		})
	}
}

func TestShouldIgnoreDeletedAccounts(t *testing.T) {
	fixture := registrationtest.NewFixture(t)
	fixture.Seed(t, fixture.Input, registrationtest.Deleted)
	fixture.Advance(registrationtest.Cooldown)
	before := fixture.Read(t)
	service := fixture.NewSignup(t, nil)

	err := service.Register(t.Context(), fixture.Input.Email)

	wantSignup(t, fixture, before, registrationtest.Ignored, err)
}

func TestShouldSerializeRegistrations(t *testing.T) {
	for _, order := range []string{registrationtest.OrderedLocks, registrationtest.Together} {
		t.Run("should issue one link when "+order, func(t *testing.T) {
			fixture := registrationtest.NewFixture(t)
			before := fixture.Read(t)
			first, second := linkRequests(fixture)

			results := fixture.Pair(t, first, second, order)

			wantSingleLink(t, fixture, before, results)
		})
	}
}

func TestShouldLimitLinks(t *testing.T) {
	t.Run("should skip before one minute", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Seed(t, fixture.Input, registrationtest.LinkQueued)
		fixture.Advance(registrationtest.Cooldown - time.Microsecond)
		fixture.Input.Email = strings.ToUpper(fixture.Input.Email)
		before := fixture.Read(t)
		service := fixture.NewSignup(t, nil)

		err := service.Register(t.Context(), fixture.Input.Email)

		wantSignup(t, fixture, before, registrationtest.Early, err)
	})
	t.Run("should retain both links at one minute", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Seed(t, fixture.Input, registrationtest.LinkQueued)
		fixture.Advance(registrationtest.Cooldown)
		before := fixture.Read(t)
		first, second := linkRequests(fixture)

		results := fixture.Pair(t, first, second, registrationtest.Together)

		wantSingleLink(t, fixture, before, results)
	})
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
			t.Run(title+"/"+minimum.String(), func(t *testing.T) {
				fixture := newTimedRegistration(t, minimum, state)
				start := time.Now()

				err := fixture.service.Register(t.Context(), fixture.Input.Email)

				fixture.wantResult(t, err, time.Since(start))
			})
		}
	}
	t.Run("should stop waiting on cancellation", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Signup.MinDuration = registrationtest.RaceTimeout
		store := &registrationtest.Store{Done: make(chan struct{}, 1)}
		service := fixture.NewSignup(t, store)
		ctx, cancel := context.WithTimeout(t.Context(), registrationtest.RaceTimeout)
		done := make(chan error, 1)
		var worker sync.WaitGroup
		t.Cleanup(func() { cancel(); worker.Wait() })

		worker.Go(func() { done <- service.Register(ctx, fixture.Input.Email) })
		beforeCancellation := waitAfterCommit(ctx, store, done)
		cancel()

		wantWaiting(t, beforeCancellation)
		wantCancelled(t, fixture, done, &worker)
	})
	t.Run("should refuse malformed addresses immediately", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Signup.MinDuration = registrationtest.RaceTimeout
		service := fixture.NewSignup(t, nil)
		start := time.Now()

		err := service.Register(t.Context(), "")

		if time.Since(start) >= responseLimit {
			t.Fatal("invalid address waited")
		}
		wantInvalidEmail(t, fixture, err)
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
			fixture, service, fault := failingSignup(t, tc.delay)

			synctest.Test(t, func(t *testing.T) {
				start := time.Now()

				err := service.Register(t.Context(), fixture.Input.Email)

				elapsed := time.Since(start)
				registrationtest.WantError(t, err, fault)
				if elapsed != tc.want {
					t.Fatalf("registration took %s, want %s", elapsed, tc.want)
				}
			})

			fixture.Starts(t, 0)
			fixture.Expect(t)
			saved := fixture.Read(t)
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
			fixture := customFixture(t, tc.state, tc.delay)
			before := fixture.Read(t)
			service := fixture.NewSignup(t, nil)

			err := service.Register(t.Context(), fixture.Input.Email)

			wantSignup(t, fixture, before, tc.outcome, err)
		})
	}
}

func TestShouldRollBackRejectedMail(t *testing.T) {
	for state, title := range map[string]string{fresh: "should roll back the first link", registrationtest.LinkQueued: "should roll back the second link", registrationtest.Verified: "should roll back the notice"} {
		t.Run(title, func(t *testing.T) {
			fixture, before, service := rejectedMailFixture(t, state)

			err := service.Register(t.Context(), fixture.Input.Email)

			wantRollback(t, fixture, before, err)
		})
	}
}

func TestShouldReturnStoreErrors(t *testing.T) {
	t.Run("should return the closed pool error", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		service := fixture.NewSignup(t, nil)
		fixture.Pool.Close()
		want := fixture.Pool.Ping(t.Context())

		err := service.Register(t.Context(), fixture.Input.Email)

		registrationtest.WantError(t, err, want)
		fixture.Starts(t, 0)
		fixture.Expect(t)
	})
	t.Run("should return the owner lookup error", func(t *testing.T) {
		fixture := registrationtest.NewFixture(t)
		fixture.Exec(t, registrationtest.RenameNotice)
		service := fixture.NewSignup(t, nil)

		err := service.Register(t.Context(), fixture.Input.Email)

		registrationtest.DatabaseError(t, err, registrationtest.ColumnCode)
		fixture.Starts(t, 0)
		fixture.Expect(t)
	})
}

func TestShouldKeepInputsPrivate(t *testing.T) {
	fixture, before, secrets := privateFixture(t)
	service := fixture.NewSignup(t, nil)
	invalid := " " + fixture.Input.Email
	fixture.Signup.Logger.InfoContext(t.Context(), message, slog.Any(configKey, fixture.Signup))

	err := service.Register(t.Context(), invalid)

	wantPrivateRefusal(t, fixture, before, secrets, err)
}
