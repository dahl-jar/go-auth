package signuptests

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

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

const (
	fresh    = "fresh"
	closed   = "closed"
	rejected = "rejected"
)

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
	config.TokenSealKeys = [][]byte{defaults.TokenSealKeys[0], defaults.TokenSealKeys[1][:opaquetoken.SealKeyBytes-1]}
	add("short seal key", config, "opaquetoken: seal key requires exactly 32 bytes")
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
		for _, duration := range []time.Duration{-floor, floor - time.Nanosecond} {
			*field = duration
			settings = append(settings, invalidSetting{name + " " + duration.String(), config, "signup: " + name + " requires at least one " + unit})
		}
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
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(fixture.Signup.Logger)
	fixture.Signup.Now, fixture.Signup.Logger = nil, nil
	service := fixture.NewSignup(t, nil)
	return fixture, service
}

func wantDefaultIssuance(t *testing.T, fixture *registrationtest.Fixture, err error, start, end time.Time) {
	t.Helper()
	registrationtest.Must(t, err)
	fixture.Starts(t, 0)
	saved := fixture.Read(t)
	if len(saved.Tokens) != 1 {
		t.Fatal("expected one verification link")
	}
	issuedAt := saved.Tokens[0].Issued
	if issuedAt.Before(start) || issuedAt.After(end) {
		t.Fatalf("issue outside clock samples: %v", issuedAt)
	}
	fixture.Now = issuedAt
	fixture.Issuance(t, registrationtest.Snapshot{}, fixture.Input)
	fixture.Expect(t, accepted(registrationtest.LinkQueued, 0))
}

func wantInvalidEmail(t *testing.T, fixture *registrationtest.Fixture, err error) {
	t.Helper()
	registrationtest.WantError(t, err, registration.ErrInvalidEmail)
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
	registrationtest.Must(t, err)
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
	registrationtest.Must(t, err)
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

func seedNotice(t *testing.T, fixture *registrationtest.Fixture) {
	t.Helper()
	before := fixture.Read(t)
	service := fixture.NewSignup(t, nil)
	err := service.Register(t.Context(), fixture.Input.Email)
	wantSignup(t, fixture, before, registrationtest.Queued, err)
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

func seedState(t *testing.T, fixture *registrationtest.Fixture, state string) {
	t.Helper()
	switch state {
	case registrationtest.Ignored:
		fixture.Seed(t, fixture.Input, registrationtest.Deleted)
	case registrationtest.Early:
		fixture.Seed(t, fixture.Input, registrationtest.LinkQueued)
	case registrationtest.Queued, registrationtest.Limited:
		fixture.Seed(t, fixture.Input, registrationtest.Verified)
		if state == registrationtest.Limited {
			seedNotice(t, fixture)
		}
	case rejected:
		fixture.Exec(t, registrationtest.RefuseMessage)
	}
	fixture.Advance(time.Second)
}

type timedRegistration struct {
	*registrationtest.Fixture
	service   *signup.Service
	before    registrationtest.Snapshot
	poolError error
	floor     time.Duration
	state     string
}

func newTimedRegistration(t *testing.T, minimum time.Duration, state string) timedRegistration {
	t.Helper()
	fixture := registrationtest.NewFixture(t)
	seedState(t, fixture, state)
	before := fixture.Read(t)
	fixture.Signup.MinDuration = minimum
	service := fixture.NewSignup(t, nil)
	var poolError error
	if state == closed {
		fixture.Pool.Close()
		poolError = fixture.Pool.Ping(t.Context())
	}
	floor := minimum
	if floor == 0 {
		floor = defaultWait
	}

	return timedRegistration{fixture, service, before, poolError, floor, state}
}

func (fixture timedRegistration) wantResult(t *testing.T, err error, elapsed time.Duration) {
	t.Helper()
	if elapsed < fixture.floor {
		t.Fatalf("registration took %s, want at least %s", elapsed, fixture.floor)
	}
	switch fixture.state {
	case closed:
		registrationtest.WantError(t, err, fixture.poolError)
	case rejected:
		registrationtest.DatabaseError(t, err, registrationtest.CheckCode)
		saved := fixture.Read(t)
		saved.Matches(t, fixture.before)
	default:
		wantSignup(t, fixture.Fixture, fixture.before, fixture.state, err)
		return
	}
	fixture.Starts(t, 0)
	fixture.Expect(t)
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
		registrationtest.WantError(t, err, context.Canceled)
	case <-time.After(responseLimit):
		t.Fatal("registration ignored cancellation")
	}
	worker.Wait()
	fixture.Expect(t)
	fixture.Starts(t, 0)
	fixture.Issuance(t, registrationtest.Snapshot{}, fixture.Input)
}

func failingSignup(t *testing.T, delay time.Duration) (*registrationtest.Fixture, *signup.Service, error) {
	t.Helper()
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
	registrationtest.Must(t, err)
	fixture.Starts(t, 1)
	before := fixture.Read(t)
	user := before.User(t, fixture.Input.Email)
	fixture.Expect(t, registrationtest.Accepted(registrationtest.VerificationOK, registrationtest.Created, user.ID))
	fixture.Advance(0)
	invalid := " " + fixture.Input.Email
	secrets := []string{fixture.Input.Username, invalid, fixture.Input.Email, user.Email, fixture.Input.Password, tokenValue, user.Hash, links.Tokens[0].Digest}
	keys := append([][]byte{fixture.Signup.TokenHashKey}, fixture.Signup.TokenSealKeys...)
	for _, key := range keys {
		secrets = append(secrets, hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key))
	}
	return fixture, before, secrets
}

func wantPrivateRefusal(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, secrets []string, err error) {
	t.Helper()
	registrationtest.WantError(t, err, registration.ErrInvalidEmail)
	records := fixture.Records(t)
	logs := fmt.Sprint(records)
	for _, secret := range secrets {
		if strings.Contains(logs, secret) || strings.Contains(err.Error(), secret) {
			t.Fatal("private input in refusal")
		}
	}
	fixture.Expect(t, registrationtest.Line{registrationtest.LevelKey: registrationtest.Info, registrationtest.MessageKey: message, configKey: "[redacted]"}, registrationtest.Refused(registrationtest.RegistrationBad, registrationtest.EmailReason, 0))
	fixture.Starts(t, 0)
	saved := fixture.Read(t)
	saved.Matches(t, before)
}

type signupData struct {
	TaggedEmail     string
	PrivateUsername string
	InvalidEmails   []string
}

func signupInputs(t *testing.T) signupData {
	t.Helper()
	encoded, err := os.ReadFile("mocks/signup.json")
	registrationtest.Must(t, err)
	var inputs signupData
	registrationtest.Must(t, json.Unmarshal(encoded, &inputs))
	return inputs
}

const (
	maxLocal  = 64
	maxLabel  = 63
	lastLabel = 61
)

func longestEmail() string {
	label := strings.Repeat("B", maxLabel)
	return strings.Repeat("A", maxLocal) + "@" + label + "." + label + "." + strings.Repeat("B", lastLabel)
}

func invalidEmails(t *testing.T) []string {
	t.Helper()
	return append(signupInputs(t).InvalidEmails, "\xff@a.co", strings.Repeat("a", maxLocal+1)+"@a.co", "u@"+strings.Repeat("b", maxLabel+1)+".co", longestEmail()+"B")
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
	if state != fresh {
		fixture.Seed(t, fixture.Input, state)
		fixture.Advance(registrationtest.Cooldown + time.Second)
	}
	before := fixture.Read(t)
	fixture.Exec(t, registrationtest.RefuseMessage)
	return fixture, before, fixture.NewSignup(t, nil)
}

func wantRollback(t *testing.T, fixture *registrationtest.Fixture, before registrationtest.Snapshot, err error) {
	t.Helper()
	registrationtest.DatabaseError(t, err, registrationtest.CheckCode)
	fixture.Read(t).Matches(t, before)
	fixture.Starts(t, 0)
	fixture.Expect(t)
}
