package verification

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	refusedVerificationEvent = "refused verification"
	usernameTakenReason      = "username taken"
	accountExistsReason      = "account exists"
	maxTokenBytes            = 128
)

var usernamePattern = regexp.MustCompile("^[A-Za-z0-9._-]{3,50}$")

type Service struct {
	config Config
	tokens *opaquetoken.Hasher
}

type VerifyInput struct {
	Token    string `json:"-"`
	Username string `json:"-"`
	Password string `json:"-"`
}

var _ slog.LogValuer = VerifyInput{}

func (input VerifyInput) LogValue() slog.Value {
	return slog.StringValue(privateValue)
}

var _ fmt.Formatter = VerifyInput{}

func (input VerifyInput) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, privateValue)
}

func NewService(config Config) (*Service, error) {
	config.MaxVerifyAttempts = cmp.Or(config.MaxVerifyAttempts, defaultMaxVerifyAttempts)
	config.PurgeBatch = cmp.Or(config.PurgeBatch, defaultPurgeBatch)
	if err := config.validate(); err != nil {
		return nil, err
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	tokenHasher, err := opaquetoken.NewHasher(config.TokenHashKey)
	if err != nil {
		return nil, err
	}
	config.TokenHashKey = nil
	return &Service{config: config, tokens: tokenHasher}, nil
}

func (service *Service) Verify(ctx context.Context, input VerifyInput) error {
	if service == nil || service.tokens == nil {
		return registration.ErrUninitialized
	}
	if input.Token == "" {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, "empty token", 0, registration.ErrInvalidToken)
	}
	if len(input.Token) > maxTokenBytes {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, "token too long", 0, registration.ErrInvalidToken)
	}
	digest := service.tokens.Digest(input.Token)
	storedVerification, err := service.config.Store.MarkAttempt(ctx, digest, service.config.MaxVerifyAttempts)
	if err != nil {
		return err
	}
	if reason := service.attemptReason(storedVerification); reason != "" {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, reason, 0, registration.ErrInvalidToken)
	}
	return service.complete(ctx, input, storedVerification.Email, digest)
}

func (service *Service) complete(ctx context.Context, input VerifyInput, email, digest string) error {
	if !usernamePattern.MatchString(input.Username) {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, "invalid username", 0, registration.ErrInvalidUsername)
	}
	if err := service.config.Policy.Validate(ctx, input.Password); err != nil {
		return service.passwordError(ctx, err)
	}
	usernameTaken, err := service.config.Store.UsernameTaken(ctx, input.Username)
	if err != nil {
		return err
	}
	if usernameTaken {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, usernameTakenReason, 0, registration.ErrUsernameTaken)
	}
	passwordHash, err := service.config.Passwords.Hash(ctx, input.Password)
	if err != nil {
		return service.passwordError(ctx, err)
	}
	return service.create(ctx, email, digest, input.Username, passwordHash)
}

func (service *Service) create(ctx context.Context, email, digest, username, passwordHash string) error {
	result, err := registration.RunTransaction(ctx, service.config.Store.InTransaction, func(transaction registration.Tx) (registration.Result, error) {
		return service.verify(ctx, transaction, email, digest, username, passwordHash)
	})
	if err != nil {
		if result.Reason != "" && (errors.Is(err, registration.ErrUsernameTaken) || errors.Is(err, registration.ErrInvalidToken)) {
			return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, result.Reason, result.UserID, err)
		}
		return err
	}
	registration.LogAccepted(ctx, service.config.Logger, "created account", result)
	return nil
}

func (service *Service) attemptReason(storedVerification *registration.StoredVerification) string {
	if storedVerification == nil {
		return "token not found or account exists"
	}
	if reason := linkReason(storedVerification, registration.NowUTC(service.config.Now)); reason != "" {
		return reason
	}
	if storedVerification.Attempts > service.config.MaxVerifyAttempts {
		return "attempts used"
	}
	return ""
}

func linkReason(storedVerification *registration.StoredVerification, now time.Time) string {
	switch {
	case storedVerification == nil:
		return "token not found"
	case !now.Before(storedVerification.ExpiresAt):
		return "token expired"
	}
	return ""
}

func (service *Service) verify(ctx context.Context, transaction registration.Tx, email, digest, username, passwordHash string) (registration.Result, error) {
	user, err := transaction.LockEmail(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	storedVerification, err := transaction.LockVerification(ctx, digest)
	if err != nil {
		return registration.Result{}, err
	}
	now := registration.NowUTC(service.config.Now)
	var result registration.Result
	if user != nil {
		result.UserID = user.ID
	}
	if reason := linkReason(storedVerification, now); reason != "" {
		result.Reason = reason
		return result, registration.ErrInvalidToken
	}
	if user != nil {
		result.Reason = accountExistsReason
		return result, registration.ErrInvalidToken
	}
	userID, err := transaction.CreateUser(ctx, username, email, passwordHash, now)
	if errors.Is(err, registration.ErrInvalidToken) {
		return registration.Result{Reason: accountExistsReason}, err
	}
	if err != nil {
		return nameConflict(result, err)
	}
	return registration.Result{UserID: userID, Outcome: "created"}, nil
}

func nameConflict(result registration.Result, err error) (registration.Result, error) {
	if errors.Is(err, registration.ErrUsernameTaken) {
		result.Reason = usernameTakenReason
	}
	return result, err
}

func (service *Service) PurgeExpired(ctx context.Context) (int64, error) {
	if service == nil || service.tokens == nil {
		return 0, registration.ErrUninitialized
	}
	count, err := service.config.Store.DeleteExpiredVerifications(ctx, registration.NowUTC(service.config.Now), service.config.PurgeBatch)
	if err != nil {
		return 0, err
	}
	service.config.Logger.InfoContext(ctx, "purged expired links", "count", count)
	return count, nil
}

func (service *Service) passwordError(ctx context.Context, err error) error {
	if password.IsRejected(err) {
		return registration.LogRefused(ctx, service.config.Logger, refusedVerificationEvent, "password rejected", 0, err)
	}
	return err
}
