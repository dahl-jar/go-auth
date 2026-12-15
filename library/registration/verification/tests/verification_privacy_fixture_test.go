package verificationtests

import (
	"slices"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/verification"
)

const (
	redacted    = "[redacted]"
	message     = "private inputs"
	configKey   = "config"
	inputKey    = "input"
	privateName = "amberReader47"
)

func wantPrivate(t *testing.T, fixture *registrationtest.Fixture, err error, secrets ...string) {
	t.Helper()
	keys := slices.Clone(fixture.Signup.TokenSealKeys)
	keys = append(keys, fixture.Verification.TokenHashKey)
	testlogs.WantNoSecrets(t, fixture.Logs.Bytes(), err, secrets...)
	testlogs.WantNoKeySecrets(t, fixture.Logs.Bytes(), err, keys...)
}

func wantPrivateCreation(t *testing.T, fixture *registrationtest.Fixture, err error, input verification.VerifyInput, before registrationtest.Snapshot) {
	t.Helper()
	testlogs.Must(t, err)
	fixture.Starts(t, 1)
	saved := fixture.Read(t)
	user := saved.User(t, fixture.Input.Email)
	wantPrivate(t, fixture, nil, privateName, fixture.Input.Email, user.Email, input.Password, user.Hash, input.Token, before.Tokens[0].Digest)
	event := wantCreated(t, fixture, before, fixture.Input)
	fixture.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: redacted, inputKey: redacted}, event)
}

func wantPrivateInvalidToken(t *testing.T, fixture *registrationtest.Fixture, err error, input verification.VerifyInput, want registrationtest.Snapshot) {
	t.Helper()
	digest := testrows.TokenDigest(t, fixture.Verification.TokenHashKey, input.Token)
	secrets := []string{input.Token, input.Username, input.Password, fixture.Input.Email, want.Users[0].Email, want.Users[0].Hash, digest}
	if len(want.Tokens) > 0 {
		secrets = append(secrets, want.Tokens[0].Email, want.Tokens[0].Digest)
	}
	wantPrivate(t, fixture, err, secrets...)
}

func privateCredentials(t *testing.T, fixture *registrationtest.Fixture) (verification.VerifyInput, registrationtest.Snapshot, *verification.Service) {
	t.Helper()
	fixture.Input.Username = privateName
	token := fixture.Seed(t, fixture.Input, link)
	before := fixture.Read(t)
	input := registrationtest.CredentialsInput(token, fixture.Input)
	service := fixture.NewVerification(t, nil)
	return input, before, service
}
