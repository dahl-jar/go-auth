package reset

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	emailaddress "github.com/dahl-jar/go-auth/library/email-address"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	maxTokenBytes       = 128
	refusedResetEvent   = "refused password reset"
	tokenNotFoundReason = "token not found"
)

type Service struct {
	config Config
	tokens *opaquetoken.Hasher
	sealer *opaquetoken.Sealer
}

func NewService(config Config) (*Service, error) {
	config.TokenLifetime = cmp.Or(config.TokenLifetime, defaultTokenLifetime)
	config.RequestCooldown = cmp.Or(config.RequestCooldown, defaultRequestCooldown)
	config.NoticeLifetime = cmp.Or(config.NoticeLifetime, defaultNoticeLifetime)
	config.MinDuration = cmp.Or(config.MinDuration, defaultMinDuration)
	config.MaxResetAttempts = cmp.Or(config.MaxResetAttempts, defaultMaxResetAttempts)
	config.PurgeBatch = cmp.Or(config.PurgeBatch, defaultPurgeBatch)
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	if err := config.validate(); err != nil {
		return nil, err
	}
	tokens, err := opaquetoken.NewHasher(config.TokenHashKey)
	if err != nil {
		return nil, err
	}
	sealer, err := opaquetoken.NewSealer(config.TokenSealKeys)
	if err != nil {
		return nil, err
	}
	config.TokenHashKey = nil
	config.TokenSealKeys = nil
	return &Service{config: config, tokens: tokens, sealer: sealer}, nil
}

func (service *Service) Request(ctx context.Context, email string) error {
	if service == nil || service.tokens == nil {
		return credentials.ErrUninitialized
	}
	normalized, err := emailaddress.Normalize(email)
	if err != nil {
		return credentials.LogRefused(ctx, service.config.Logger, "refused password reset request", "invalid email", 0, credentials.ErrInvalidEmail)
	}
	start := time.Now()
	result, err := credentials.RunTransaction(ctx, service.config.Store.InTransaction, func(transaction credentials.Tx) (credentials.Result, error) {
		return service.request(ctx, transaction, normalized)
	})
	remaining := service.config.MinDuration - time.Since(start)
	if err == nil {
		credentials.LogAccepted(ctx, service.config.Logger, "accepted password reset request", result)
	}
	return service.finishRequest(ctx, remaining, err)
}

func (service *Service) finishRequest(ctx context.Context, remaining time.Duration, err error) error {
	if remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return cmp.Or(err, ctx.Err())
}

func (service *Service) request(ctx context.Context, transaction credentials.Tx, email string) (credentials.Result, error) {
	user, err := transaction.LockUserByEmail(ctx, email)
	if err != nil {
		return credentials.Result{}, err
	}
	if user == nil {
		return credentials.Result{Outcome: "unknown"}, nil
	}
	if user.Deleted {
		return credentials.Result{UserID: user.ID, Outcome: "deleted_ignored"}, nil
	}
	last, err := transaction.LastResetAt(ctx, user.ID)
	if err != nil {
		return credentials.Result{}, err
	}
	now := credentials.NowUTC(service.config.Now)
	if last != nil && now.Before(last.Add(service.config.RequestCooldown)) {
		return credentials.Result{UserID: user.ID, Outcome: "cooldown"}, nil
	}
	allowed, err := transaction.TakeResetMailToken(ctx, user.ID, now)
	if err != nil {
		return credentials.Result{}, err
	}
	if !allowed {
		return credentials.Result{UserID: user.ID, Outcome: "daily_limit"}, nil
	}
	return credentials.Result{UserID: user.ID, Outcome: "reset_queued"}, service.issue(ctx, transaction, *user, now)
}

func (service *Service) issue(ctx context.Context, transaction credentials.Tx, user credentials.StoredUser, now time.Time) error {
	if err := clearReset(ctx, transaction, user); err != nil {
		return err
	}
	token := opaquetoken.New()
	expiresAt := now.Add(service.config.TokenLifetime)
	message := outbox.Message{Kind: outbox.KindPasswordReset, Recipient: user.Email, ExpiresAt: expiresAt}
	mailID, err := transaction.Enqueue(ctx, message, service.sealer.Seal(token, message.TokenBinding()), now)
	if err != nil {
		return err
	}
	return transaction.InsertResetToken(ctx, user.ID, service.tokens.Digest(token), mailID, now, expiresAt)
}

func (service *Service) Reset(ctx context.Context, input Input) error {
	if service == nil || service.tokens == nil {
		return credentials.ErrUninitialized
	}
	if input.Token == "" {
		return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, "empty token", 0, credentials.ErrInvalidToken)
	}
	if len(input.Token) > maxTokenBytes {
		return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, "token too long", 0, credentials.ErrInvalidToken)
	}
	digest := service.tokens.Digest(input.Token)
	token, err := service.config.Store.MarkResetAttempt(ctx, digest, service.config.MaxResetAttempts)
	if err != nil {
		return err
	}
	var userID int64
	if token != nil {
		userID = token.UserID
	}
	if reason := tokenReason(token, credentials.NowUTC(service.config.Now)); reason != "" {
		return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, reason, userID, credentials.ErrInvalidToken)
	}
	if token.Attempts > service.config.MaxResetAttempts {
		return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, "attempts used", userID, credentials.ErrInvalidToken)
	}
	return service.complete(ctx, userID, digest, input.NewPassword)
}

func tokenReason(token *credentials.StoredResetToken, now time.Time) string {
	if token == nil {
		return tokenNotFoundReason
	}
	if !now.Before(token.ExpiresAt) {
		return "token expired"
	}
	return ""
}

func (service *Service) complete(ctx context.Context, userID int64, digest, newPassword string) error {
	if err := service.config.Policy.Validate(ctx, newPassword); err != nil {
		return service.passwordError(ctx, userID, err)
	}
	hash, err := service.config.Passwords.Hash(ctx, newPassword)
	if err != nil {
		return service.passwordError(ctx, userID, err)
	}
	result, err := credentials.RunTransaction(ctx, service.config.Store.InTransaction, func(transaction credentials.Tx) (credentials.Result, error) {
		return service.redeem(ctx, transaction, userID, digest, hash)
	})
	if err != nil {
		if result.Reason != "" && errors.Is(err, credentials.ErrInvalidToken) {
			return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, result.Reason, result.UserID, err)
		}
		return err
	}
	credentials.LogAccepted(ctx, service.config.Logger, "reset password", result)
	return nil
}

func (service *Service) passwordError(ctx context.Context, userID int64, err error) error {
	if password.IsRejected(err) {
		return credentials.LogRefused(ctx, service.config.Logger, refusedResetEvent, "password rejected", userID, err)
	}
	return err
}

func (service *Service) redeem(ctx context.Context, transaction credentials.Tx, userID int64, digest, hash string) (credentials.Result, error) {
	user, err := transaction.LockUserByID(ctx, userID)
	if err != nil {
		return credentials.Result{}, err
	}
	if user == nil || user.Deleted {
		return credentials.Result{UserID: userID, Reason: "user unavailable"}, credentials.ErrInvalidToken
	}
	token, err := transaction.LockResetToken(ctx, digest)
	if err != nil {
		return credentials.Result{}, err
	}
	now := credentials.NowUTC(service.config.Now)
	if reason := tokenReason(token, now); reason != "" {
		return credentials.Result{UserID: userID, Reason: reason}, credentials.ErrInvalidToken
	}
	if token.UserID != userID {
		return credentials.Result{UserID: userID, Reason: tokenNotFoundReason}, credentials.ErrInvalidToken
	}
	if err := replace(ctx, transaction, *user, hash, now); err != nil {
		return credentials.Result{}, err
	}
	if err := clearReset(ctx, transaction, *user); err != nil {
		return credentials.Result{}, err
	}
	notice := outbox.Message{Kind: outbox.KindPasswordChanged, Recipient: user.Email, ExpiresAt: now.Add(service.config.NoticeLifetime)}
	if _, err := transaction.Enqueue(ctx, notice, nil, now); err != nil {
		return credentials.Result{}, err
	}
	return credentials.Result{UserID: user.ID, Outcome: "reset"}, nil
}

func replace(ctx context.Context, transaction credentials.Tx, user credentials.StoredUser, hash string, now time.Time) error {
	if err := transaction.ReplacePasswordHash(ctx, user.ID, hash); err != nil {
		return err
	}
	if err := transaction.MarkEmailVerified(ctx, user.ID, now); err != nil {
		return err
	}
	return transaction.RevokeSessions(ctx, user.ID, "", now)
}

func clearReset(ctx context.Context, transaction credentials.Tx, user credentials.StoredUser) error {
	if err := transaction.DeleteResetMail(ctx, user.ID); err != nil {
		return err
	}
	return transaction.DeleteResetTokens(ctx, user.ID)
}

func (service *Service) PurgeExpired(ctx context.Context) (int64, error) {
	if service == nil || service.tokens == nil {
		return 0, credentials.ErrUninitialized
	}
	count, err := service.config.Store.DeleteExpiredResetTokens(ctx, credentials.NowUTC(service.config.Now), service.config.PurgeBatch)
	if err != nil {
		return 0, err
	}
	service.config.Logger.InfoContext(ctx, "purged expired reset tokens", "count", count)
	return count, nil
}
