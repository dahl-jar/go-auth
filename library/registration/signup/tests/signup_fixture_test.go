package signuptests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/registration"
	registrationtest "github.com/dahl-jar/go-auth/library/registration/registration-test"
	"github.com/dahl-jar/go-auth/library/registration/signup"
)

const (
	defaultWait   = 250 * time.Millisecond
	customWait    = 40 * time.Millisecond
	cancelDelay   = 20 * time.Millisecond
	responseLimit = time.Second
)

const unregisteredAccount = "fresh"

type invalidSetting struct {
	name   string
	config signup.Config
	reason string
}

func minimumSettings(config signup.Config) signup.Config {
	config.TokenLifetime = time.Second
	config.LinkCooldown = time.Second
	config.NoticeCooldown = time.Second
	config.MinDuration = time.Millisecond
	return config
}

func invalidSettings(defaults signup.Config) []invalidSetting {
	var settings []invalidSetting
	add := func(name string, config signup.Config, reason string) {
		settings = append(settings, invalidSetting{name, config, reason})
	}
	config := defaults
	config.Store = nil
	add("missing store", config, "signup: missing registration store")
	config = defaults
	config.TokenHashKey = config.TokenHashKey[:opaquetoken.MinKeyBytes-1]
	add("short hash key", config, "opaquetoken: key requires 32 bytes or more")
	config = defaults
	config.TokenSealKeys = nil
	add("missing seal keys", config, "opaquetoken: seal key list is empty")
	config = defaults
	config.TokenLifetime = time.Second
	add("lifetime below cooldown", config, "signup: TokenLifetime requires at least LinkCooldown")
	return append(settings, invalidDurations(defaults)...)
}

func invalidDurations(config signup.Config) []invalidSetting {
	var settings []invalidSetting
	for name, field := range map[string]*time.Duration{"TokenLifetime": &config.TokenLifetime, "LinkCooldown": &config.LinkCooldown, "NoticeCooldown": &config.NoticeCooldown, "MinDuration": &config.MinDuration} {
		floor, unit := time.Second, "second"
		if field == &config.MinDuration {
			floor, unit = time.Millisecond, "millisecond"
		}
		duration := floor - time.Nanosecond
		*field = duration
		settings = append(settings, invalidSetting{name + " " + duration.String(), config, "signup: " + name + " requires at least one " + unit})
		*field = floor
	}
	return settings
}

func wantRejectedSettings(t *testing.T, service *signup.Service, err error, want string) {
	t.Helper()
	if service != nil || err == nil || err.Error() != want {
		t.Fatalf("NewService returned service=%t, error=%v, want nil and %q", service != nil, err, want)
	}
}

func sample() time.Time {
	now := time.Now()
	utc := now.UTC()
	return utc.Truncate(time.Microsecond)
}

func accepted(outcome string, userID int64) registrationtest.Line {
	return registrationtest.Accepted(registrationtest.RegistrationOK, outcome, userID)
}

func defaultSignup(t *testing.T) (*registrationtest.Fixture, *signup.Service) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	testlogs.SetDefaultLogger(t, fixture.Signup.Logger)
	fixture.Signup.Now, fixture.Signup.Logger = nil, nil
	service := fixture.NewSignup(t, nil)
	return fixture, service
}

func wantDefaultIssuance(t *testing.T, fixture *registrationtest.Fixture, err error, start, end time.Time) {
	t.Helper()
	testlogs.Must(t, err)
	fixture.Starts(t, 0)
	saved := fixture.Read(t)
	if len(saved.Tokens) != 1 {
		t.Fatal("expected one verification link")
	}
	issuedAt := saved.Tokens[0].Issued
	if issuedAt.Before(start) || issuedAt.After(end) {
		t.Fatalf("issue outside clock samples: %v", issuedAt)
	}
	fixture.Clock.Set(issuedAt)
	fixture.Issuance(t, registrationtest.Snapshot{}, fixture.Input)
	fixture.Expect(t, accepted(registrationtest.LinkQueued, 0))
}

func wantInvalidEmail(t *testing.T, fixture *registrationtest.Fixture, err error) {
	t.Helper()
	testlogs.WantError(t, err, registration.ErrInvalidEmail)
	fixture.Expect(t, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
	fixture.Starts(t, 0)
	fixture.Read(t).Matches(t, registrationtest.Snapshot{})
}

func verificationSignup(t *testing.T, email string) (*registrationtest.Fixture, *registrationtest.Store, *signup.Service) {
	t.Helper()
	const fraction = time.Microsecond - time.Nanosecond
	fixture := registrationtest.NewFixture(t)
	fixture.Input.Email = email
	fixture.Advance(fraction)
	store := &registrationtest.Store{}
	service := fixture.NewSignup(t, store)

	return fixture, store, service
}

func wantQueuedVerification(t *testing.T, fixture *registrationtest.Fixture, store *registrationtest.Store, err error) registrationtest.Snapshot {
	t.Helper()
	testlogs.Must(t, err)
	if ticks := fixture.Ticks.Load(); ticks != 1 {
		t.Fatalf("clock reads = %d", ticks)
	}
	if len(store.Tokens) != 1 || store.Tokens[0] != "" {
		t.Fatal("expected one enqueue without plaintext")
	}
	fixture.Starts(t, 0)
	saved := fixture.Issuance(t, registrationtest.Snapshot{}, fixture.Input)
	fixture.Expect(t, accepted(registrationtest.LinkQueued, 0))
	return saved
}

func wantPrivateToken(t *testing.T, saved registrationtest.Snapshot, tokenValue string) {
	t.Helper()
	mail := saved.Mail[0]
	if tokenValue == "" || bytes.Contains(mail.SealedToken, []byte(tokenValue)) || strings.Contains(mail.Kind+mail.Recipient+saved.Tokens[0].Digest, tokenValue) {
		t.Fatal("invalid verification token storage")
	}
}

func wantSignup(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, outcome string, err error) {
	t.Helper()
	testlogs.Must(t, err)
	fixture.Starts(t, 0)
	var userID int64
	if len(before.Users) > 0 {
		userID = before.Users[0].ID
	}
	fixture.Expect(t, accepted(outcome, userID))
	switch outcome {
	case registrationtest.LinkQueued:
		fixture.Issuance(t, before, fixture.Input)
	case registrationtest.Queued:
		fixture.Notice(t, before)
	default:
		saved := fixture.Read(t)
		saved.Matches(t, before)
	}
}

func registerAndExpect(t *testing.T, fixture *registrationtest.Fixture, outcome string) {
	t.Helper()
	before := fixture.Read(t)
	service := fixture.NewSignup(t, nil)

	err := service.Register(t.Context(), fixture.Input.Email)

	wantSignup(t, fixture, before, outcome, err)
}

func seedNotice(t *testing.T, fixture *registrationtest.Fixture) {
	t.Helper()
	registerAndExpect(t, fixture, registrationtest.Queued)
	fixture.Advance(0)
}

func verifiedFixture(t *testing.T) *registrationtest.Fixture {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	fixture.Seed(t, fixture.Input, registrationtest.Verified)
	fixture.Advance(time.Second)
	return fixture
}

func linkRequests(fixture *registrationtest.Fixture) (registrationtest.Operation, registrationtest.Operation) {
	first := registrationtest.Register(strings.ToLower(fixture.Input.Email))
	second := registrationtest.Register(strings.ToUpper(fixture.Input.Email))

	return first, second
}

func wantSingleLink(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, results [registrationtest.Contenders]registrationtest.Answer) {
	t.Helper()
	registrationtest.Both(t, results)
	fixture.Starts(t, 0)
	fixture.Expect(t, accepted(registrationtest.LinkQueued, 0), accepted(registrationtest.Early, 0))
	fixture.Issuance(t, before, fixture.Input)
}

type timedRegistration struct {
	*registrationtest.Fixture
	service *signup.Service
	before  registrationtest.Snapshot
}

func newTimedRegistration(t *testing.T) timedRegistration {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	fixture.Advance(time.Second)
	before := fixture.Read(t)
	fixture.Signup.MinDuration = 0
	service := fixture.NewSignup(t, nil)

	return timedRegistration{fixture, service, before}
}

func (fixture timedRegistration) wantResult(t *testing.T, err error, elapsed time.Duration) {
	t.Helper()
	if elapsed < defaultWait {
		t.Fatalf("registration took %s, want at least %s", elapsed, defaultWait)
	}
	wantSignup(t, fixture.Fixture, fixture.before, registrationtest.LinkQueued, err)
}

type registrationWait struct {
	contextError error
	returned     bool
	result       error
}

func waitAfterCommit(ctx context.Context, store *registrationtest.Store, done <-chan error) registrationWait {
	select {
	case <-store.Done:
	case <-ctx.Done():
		return registrationWait{contextError: ctx.Err()}
	}
	select {
	case <-time.After(cancelDelay):
		return registrationWait{}
	case err := <-done:
		return registrationWait{returned: true, result: err}
	}
}

func wantWaiting(t *testing.T, observed registrationWait) {
	t.Helper()
	if observed.contextError != nil {
		t.Fatal(observed.contextError)
	}
	if observed.returned {
		t.Fatalf("returned before cancellation: %v", observed.result)
	}
}

func wantCancelled(t *testing.T, fixture *registrationtest.Fixture, done <-chan error, worker *sync.WaitGroup) {
	t.Helper()
	select {
	case err := <-done:
		testlogs.WantError(t, err, context.Canceled)
	case <-time.After(responseLimit):
		t.Fatal("registration ignored cancellation")
	}
	worker.Wait()
	fixture.Expect(t)
	fixture.Starts(t, 0)
	fixture.Issuance(t, registrationtest.Snapshot{}, fixture.Input)
}

func failingSignup(t *testing.T) (*registrationtest.Fixture, *signup.Service, error) {
	t.Helper()
	const delay = 10 * time.Millisecond
	fixture := registrationtest.NewFixture(t)
	fixture.Signup.MinDuration = customWait
	fault := errors.New("transaction unavailable")
	store := &registrationtest.Store{BeforeTransaction: func(context.Context) error { time.Sleep(delay); return fault }}
	service := fixture.NewSignup(t, store)
	return fixture, service, fault
}

const (
	message   = "private inputs"
	configKey = "config"
)

func privateFixture(t *testing.T) (*registrationtest.Fixture, registrationtest.Snapshot, []string) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	fixture.Input.Username = signupInputs(t).PrivateUsername
	tokenValue := fixture.Seed(t, fixture.Input, registrationtest.LinkQueued)
	links := fixture.Read(t)
	verificationService := fixture.NewVerification(t, nil)
	input := registrationtest.CredentialsInput(tokenValue, fixture.Input)
	err := verificationService.Verify(t.Context(), input)
	testlogs.Must(t, err)
	fixture.Starts(t, 1)
	before := fixture.Read(t)
	user := before.User(t, fixture.Input.Email)
	fixture.Expect(t, registrationtest.Accepted(registrationtest.VerificationOK, registrationtest.Created, user.ID))
	fixture.Advance(0)
	invalid := " " + fixture.Input.Email
	secrets := []string{fixture.Input.Username, invalid, fixture.Input.Email, user.Email, fixture.Input.Password, tokenValue, user.Hash, links.Tokens[0].Digest}
	return fixture, before, secrets
}

func wantPrivateRefusal(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, secrets []string, err error) {
	t.Helper()
	testlogs.WantError(t, err, registration.ErrInvalidEmail)
	keys := append([][]byte{fixture.Signup.TokenHashKey}, fixture.Signup.TokenSealKeys...)
	testlogs.WantNoSecrets(t, fixture.Logs.Bytes(), err, secrets...)
	testlogs.WantNoKeySecrets(t, fixture.Logs.Bytes(), err, keys...)
	fixture.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: "[redacted]"}, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
	fixture.Starts(t, 0)
	saved := fixture.Read(t)
	saved.Matches(t, before)
}

type signupData struct {
	TaggedEmail     string
	PrivateUsername string
}

func signupInputs(t *testing.T) signupData {
	t.Helper()
	encoded, err := os.ReadFile("mocks/signup.json")
	testlogs.Must(t, err)
	var inputs signupData
	testlogs.Must(t, json.Unmarshal(encoded, &inputs))
	return inputs
}

func customFixture(t *testing.T, state string, delay time.Duration) *registrationtest.Fixture {
	t.Helper()
	fixture := registrationtest.Custom(t)
	fixture.Seed(t, fixture.Input, state)
	if state == registrationtest.Verified {
		seedNotice(t, fixture)
	}
	fixture.Advance(delay)
	return fixture
}

func rejectedMailFixture(t *testing.T, state string) (*registrationtest.Fixture, registrationtest.Snapshot, *signup.Service) {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	if state != unregisteredAccount {
		fixture.Seed(t, fixture.Input, state)
		fixture.Advance(registrationtest.Cooldown + time.Second)
	}
	before := fixture.Read(t)
	fixture.Exec(t, testlocks.RejectOutboxInsert)
	return fixture, before, fixture.NewSignup(t, nil)
}

func wantRollback(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, err error) {
	t.Helper()
	registrationtest.DatabaseError(t, err, registrationtest.CheckCode)
	fixture.Read(t).Matches(t, before)
	fixture.Starts(t, 0)
	fixture.Expect(t)
}
