package verificationtests

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/registration"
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
	text := fixture.Logs.String()
	if err != nil {
		text += err.Error()
	}
	keys := slices.Clone(fixture.Signup.TokenSealKeys)
	keys = append(keys, fixture.Verification.TokenHashKey)
	for _, key := range keys {
		secrets = append(secrets, hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key))
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatal("private input in log or error")
		}
	}
}

func privateRefusal(t *testing.T, reason string) (*registrationtest.Fixture, verification.VerifyInput, registrationtest.Snapshot, []string, error) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	owner := fixture.Input
	owner.Username = privateName
	fixture.Seed(t, owner, registrationtest.Verified)
	other := registrationtest.Other()
	token := fixture.Seed(t, other, link)
	input := registrationtest.CredentialsInput(token, other)
	input.Username = privateName
	want := registration.ErrInvalidToken
	switch reason {
	case unavailable:
		input.Token = rand.Text()
	case tooLong:
		input.Token = strings.Repeat("x", maxToken+1)
	case registrationtest.Expired:
		fixture.Advance(registrationtest.Day)
	case invalidName:
		input.Username += " "
		want = registration.ErrInvalidUsername
	case registrationtest.Taken:
		want = registration.ErrUsernameTaken
	case badPassword:
		input.Password = shortPassword
		want = password.ErrTooShort
	}
	before := fixture.Read(t)
	if input.Token == token {
		before = afterAttempt(t, fixture, token)
	}
	hasher, hashErr := opaquetoken.NewHasher(fixture.Verification.TokenHashKey)
	registrationtest.Must(t, hashErr)

	secrets := []string{privateName, input.Username, input.Password, owner.Email, owner.Password, before.Users[0].Email, before.Users[0].Hash, other.Email, other.Password, token, input.Token, hasher.Digest(input.Token), before.Tokens[0].Digest}
	return fixture, input, before, secrets, want
}

func wantPrivateCreation(t *testing.T, fixture *registrationtest.Fixture, err error, input verification.VerifyInput, before registrationtest.Snapshot) {
	t.Helper()
	registrationtest.Must(t, err)
	fixture.Starts(t, 1)
	saved := fixture.Read(t)
	user := saved.User(t, fixture.Input.Email)
	wantPrivate(t, fixture, nil, privateName, fixture.Input.Email, user.Email, input.Password, user.Hash, input.Token, before.Tokens[0].Digest)
	event := wantCreated(t, fixture, before, fixture.Input)
	fixture.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: redacted, inputKey: redacted}, event)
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
