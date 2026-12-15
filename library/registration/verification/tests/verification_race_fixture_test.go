package verificationtests

import (
	"bytes"
	"slices"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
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
	testlogs.Must(t, err)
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
	testlogs.Must(t, results[0].Err)
	testlogs.WantError(t, results[1].Err, registration.ErrUsernameTaken)
	fixture.Starts(t, registrationtest.Contenders)
	event := wantCreated(t, fixture, want, firstUser)
	fixture.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, registrationtest.Taken, 0))
}

func competingLinks(t *testing.T, fixture *registrationtest.Fixture) (registrationtest.Input, verification.VerifyInput, verification.VerifyInput) {
	t.Helper()
	firstUser, secondUser := fixture.Input, registrationtest.Other()
	secondUser.Email = firstUser.Email
	first := fixture.Seed(t, firstUser, link)
	return firstUser, registrationtest.CredentialsInput(first, firstUser), registrationtest.CredentialsInput(first, secondUser)
}

func wantSingleWinner(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, winner registrationtest.Input, results raceResults) {
	t.Helper()
	testlogs.Must(t, results[0].Err)
	testlogs.WantError(t, results[1].Err, registration.ErrInvalidToken)
	fixture.Starts(t, registrationtest.Contenders)
	event := wantCreated(t, fixture, before, winner)
	saved := fixture.Read(t)
	user := saved.User(t, winner.Email)
	fixture.Expect(t, event, registrationtest.Refused(registrationtest.VerificationBad, "token not found", user.ID))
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
