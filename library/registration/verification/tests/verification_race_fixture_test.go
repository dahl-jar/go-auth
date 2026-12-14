package verificationtests

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

func cloneCallerKeys(fixture *registrationtest.Fixture) ([]byte, [][]byte) {
	hashKey := bytes.Clone(fixture.Signup.TokenHashKey)
	sealKeys := slices.Clone(fixture.Signup.TokenSealKeys)
	for i, sealKey := range sealKeys {
		sealKeys[i] = bytes.Clone(sealKey)
	}
	return hashKey, sealKeys
}

func wantUnchangedKeys(t *testing.T, fixture *registrationtest.Fixture, hashKey []byte, sealKeys [][]byte) {
	t.Helper()
	if !bytes.Equal(hashKey, fixture.Signup.TokenHashKey) || !bytes.Equal(hashKey, fixture.Verification.TokenHashKey) || !slices.EqualFunc(sealKeys, fixture.Signup.TokenSealKeys, bytes.Equal) {
		t.Fatal("constructor changed caller keys")
	}
}

func replaceCallerKeys(fixture *registrationtest.Fixture, hashKey []byte, sealKeys [][]byte) {
	clear(fixture.Signup.TokenHashKey)
	clear(fixture.Verification.TokenHashKey)
	for _, sealKey := range fixture.Signup.TokenSealKeys {
		clear(sealKey)
	}
	clear(fixture.Signup.TokenSealKeys)
	fixture.Signup.TokenHashKey, fixture.Verification.TokenHashKey = hashKey, hashKey
	fixture.Signup.TokenSealKeys = sealKeys
}

func wantIssued(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, err error) string {
	t.Helper()
	registrationtest.Must(t, err)
	fixture.Starts(t, 0)
	saved := fixture.Issuance(t, before, fixture.Input)
	fixture.Expect(t, registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0))
	mail := saved.NewMail(t, before, len(before.Mail))
	return fixture.Raw(t, mail)
}

type raceResults = [registrationtest.Contenders]registrationtest.Answer

func wantOneName(t *testing.T, fixture *registrationtest.Fixture, want registrationtest.Snapshot, firstUser, secondUser registrationtest.Input, results raceResults) {
	t.Helper()
	if results[0].Err != nil {
		firstUser = secondUser
		results[0], results[1] = results[1], results[0]
	}
	registrationtest.Must(t, results[0].Err)
	registrationtest.WantError(t, results[1].Err, registration.ErrUsernameTaken)
	fixture.Starts(t, registrationtest.Contenders)
	event := wantCreated(t, fixture, want, firstUser)
	fixture.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, registrationtest.Taken, 0))
}

func competingLinks(t *testing.T, fixture *registrationtest.Fixture, same, reverse bool) (registrationtest.Input, verification.VerifyInput, verification.VerifyInput) {
	t.Helper()
	firstUser, secondUser := fixture.Input, registrationtest.Other()
	secondUser.Email = firstUser.Email
	first := fixture.Seed(t, firstUser, link)
	fixture.Advance(secondIssue)
	second := fixture.Seed(t, secondUser, link)
	fixture.Advance(time.Second)
	if same {
		second = first
	}
	if reverse {
		firstUser, secondUser = secondUser, firstUser
		first, second = second, first
	}
	return firstUser, registrationtest.CredentialsInput(first, firstUser), registrationtest.CredentialsInput(second, secondUser)
}

func wantSingleWinner(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, winner registrationtest.Input, results raceResults) {
	t.Helper()
	registrationtest.Must(t, results[0].Err)
	registrationtest.WantError(t, results[1].Err, registration.ErrInvalidToken)
	fixture.Starts(t, registrationtest.Contenders)
	event := wantCreated(t, fixture, before, winner)
	saved := fixture.Read(t)
	user := saved.User(t, winner.Email)
	fixture.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, missing, user.ID))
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

func registrationRace(t *testing.T, fixture *registrationtest.Fixture, purgeFirst bool) (*signup.Service, *verification.Service) {
	t.Helper()
	writer, cleaner := &registrationtest.Store{}, &registrationtest.Store{}
	done := make(chan struct{}, 1)
	if purgeFirst {
		writer.BeforeTransaction = await(done)
		cleaner.AfterPurge = release(done)
	} else {
		writer.Done = done
		cleaner.BeforePurge = await(done)
	}
	issuer := fixture.NewSignup(t, writer)
	verifier := fixture.NewVerification(t, cleaner)

	return issuer, verifier
}

func wantFreshLink(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, results raceResults) {
	t.Helper()
	registrationtest.Both(t, results)
	if results[1].Count != 1 {
		t.Fatalf("purged %d links", results[1].Count)
	}
	fixture.Starts(t, 0)
	fixture.Expect(t, registrationtest.Purged(1), registrationtest.Accepted(registrationtest.RegistrationOK, registrationtest.LinkQueued, 0))
	fixture.Issuance(t, before, fixture.Input)
}

func noBarrier(context.Context, <-chan registrationtest.Answer) {}

func verificationRace(t *testing.T, fixture *registrationtest.Fixture, expiring, purgeFirst bool) (*verification.Service, *verification.Service, chan struct{}, context.Context) {
	t.Helper()
	writer, cleaner := &registrationtest.Store{}, &registrationtest.Store{}
	ready, done := make(chan struct{}), make(chan struct{})
	now := fixture.Now
	cutoff := now
	if expiring {
		cutoff = now.Add(registrationtest.Day)
	}
	fixture.Verification.Now = func() time.Time { return cutoff }
	purger := fixture.NewVerification(t, cleaner)
	ctx, cancel := context.WithTimeout(t.Context(), registrationtest.RaceTimeout)
	t.Cleanup(cancel)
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
	fixture.Verification.Now = func() time.Time {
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
	service := fixture.NewVerification(t, writer)
	return service, purger, ready, ctx
}

func wantRacePurge(t *testing.T, fixture *registrationtest.Fixture, ctx context.Context, purged registrationtest.Answer, count int64) {
	t.Helper()
	registrationtest.Must(t, ctx.Err())
	registrationtest.Must(t, purged.Err)
	if purged.Count != count {
		t.Fatalf("purge count=%d want %d", purged.Count, count)
	}
	fixture.Starts(t, 1)
}

func competingNames(t *testing.T, fixture *registrationtest.Fixture) (registrationtest.Input, registrationtest.Input, registrationtest.Snapshot, string, string) {
	t.Helper()
	firstUser, secondUser := fixture.Input, registrationtest.Other()
	left := fixture.Seed(t, firstUser, link)
	right := fixture.Seed(t, secondUser, link)
	want := fixture.Read(t)
	for i := range want.Tokens {
		want.Tokens[i].Attempts++
	}
	firstUser.Username, secondUser.Username = "reader", "READER"
	return firstUser, secondUser, want, left, right
}
