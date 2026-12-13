package verification

import (
	"cmp"
	"context"
	"errors"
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
	Token, Username, Password string
}

var _ slog.LogValuer = VerifyInput{}

func (i VerifyInput) LogValue() slog.Value {
	return slog.StringValue(privateValue)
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
	tokens, err := opaquetoken.NewHasher(config.TokenHashKey)
	if err != nil {
		return nil, err
	}
	config.TokenHashKey = nil
	return &Service{config: config, tokens: tokens}, nil
}

func (s *Service) Verify(ctx context.Context, input VerifyInput) error {
	if s == nil || s.tokens == nil {
		return registration.ErrUninitialized
	}
	if input.Token == "" {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, "empty token", 0, registration.ErrInvalidToken)
	}
	if len(input.Token) > maxTokenBytes {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, "token too long", 0, registration.ErrInvalidToken)
	}
	digest := s.tokens.Digest(input.Token)
	v, err := s.config.Store.MarkAttempt(ctx, digest, s.config.MaxVerifyAttempts)
	if err != nil {
		return err
	}
	if reason := s.attemptReason(v); reason != "" {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, reason, 0, registration.ErrInvalidToken)
	}
	return s.complete(ctx, input, v.Email, digest)
}

func (s *Service) complete(ctx context.Context, input VerifyInput, email, digest string) error {
	if !usernamePattern.MatchString(input.Username) {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, "invalid username", 0, registration.ErrInvalidUsername)
	}
	if err := s.config.Policy.Validate(ctx, input.Password); err != nil {
		return s.passwordError(ctx, err)
	}
	taken, err := s.config.Store.UsernameTaken(ctx, input.Username)
	if err != nil {
		return err
	}
	if taken {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, usernameTakenReason, 0, registration.ErrUsernameTaken)
	}
	hash, err := s.config.Passwords.Hash(ctx, input.Password)
	if err != nil {
		return s.passwordError(ctx, err)
	}
	return s.create(ctx, email, digest, input.Username, hash)
}

func (s *Service) create(ctx context.Context, email, digest, username, hash string) error {
	r, err := registration.RunTransaction(ctx, s.config.Store.InTransaction, func(tx registration.Tx) (registration.Result, error) {
		return s.verify(ctx, tx, email, digest, username, hash)
	})
	if err != nil {
		if r.Reason != "" && (errors.Is(err, registration.ErrUsernameTaken) || errors.Is(err, registration.ErrInvalidToken)) {
			return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, r.Reason, r.UserID, err)
		}
		return err
	}
	registration.LogAccepted(ctx, s.config.Logger, "created account", r)
	return nil
}

func (s *Service) attemptReason(v *registration.StoredVerification) string {
	if v == nil {
		return "token not found or account exists"
	}
	if reason := linkReason(v, registration.NowUTC(s.config.Now)); reason != "" {
		return reason
	}
	if v.Attempts > s.config.MaxVerifyAttempts {
		return "attempts used"
	}
	return ""
}

func linkReason(v *registration.StoredVerification, now time.Time) string {
	switch {
	case v == nil:
		return "token not found"
	case !now.Before(v.ExpiresAt):
		return "token expired"
	}
	return ""
}

func (s *Service) verify(ctx context.Context, tx registration.Tx, email, digest, username, hash string) (registration.Result, error) {
	user, err := tx.LockEmail(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	v, err := tx.LockVerification(ctx, digest)
	if err != nil {
		return registration.Result{}, err
	}
	now := registration.NowUTC(s.config.Now)
	var r registration.Result
	if user != nil {
		r.UserID = user.ID
	}
	if reason := linkReason(v, now); reason != "" {
		r.Reason = reason
		return r, registration.ErrInvalidToken
	}
	if user != nil {
		r.Reason = accountExistsReason
		return r, registration.ErrInvalidToken
	}
	id, err := tx.CreateUser(ctx, username, email, hash, now)
	if errors.Is(err, registration.ErrInvalidToken) {
		return registration.Result{Reason: accountExistsReason}, err
	}
	if err != nil {
		return nameConflict(r, err)
	}
	return registration.Result{UserID: id, Outcome: "created"}, nil
}

func nameConflict(r registration.Result, err error) (registration.Result, error) {
	if errors.Is(err, registration.ErrUsernameTaken) {
		r.Reason = usernameTakenReason
	}
	return r, err
}

func (s *Service) PurgeExpired(ctx context.Context) (int64, error) {
	if s == nil || s.tokens == nil {
		return 0, registration.ErrUninitialized
	}
	count, err := s.config.Store.DeleteExpiredVerifications(ctx, registration.NowUTC(s.config.Now), s.config.PurgeBatch)
	if err != nil {
		return 0, err
	}
	s.config.Logger.InfoContext(ctx, "purged expired links", "count", count)
	return count, nil
}

func (s *Service) passwordError(ctx context.Context, err error) error {
	if errors.Is(err, password.ErrTooShort) || errors.Is(err, password.ErrOverMaxLength) || errors.Is(err, password.ErrCommon) || errors.Is(err, password.ErrTooLong) {
		return registration.LogRefused(ctx, s.config.Logger, refusedVerificationEvent, "password rejected", 0, err)
	}
	return err
}
