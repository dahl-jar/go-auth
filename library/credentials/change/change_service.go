package change

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	refusedChangeEvent       = "refused password change"
	missingUserReason        = "user not found"
	credentialsChangedReason = "credentials changed"
)

type Service struct {
	config Config
	tokens *opaquetoken.Hasher
}

func NewService(config Config) (*Service, error) {
	config.NoticeLifetime = cmp.Or(config.NoticeLifetime, defaultNoticeLifetime)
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
	config.TokenHashKey = nil
	return &Service{config: config, tokens: tokens}, nil
}

func (service *Service) Change(ctx context.Context, input Input) error {
	if service == nil || service.tokens == nil {
		return credentials.ErrUninitialized
	}
	config := service.config
	verifiedHash, err := service.verifyCurrent(ctx, input)
	if err != nil {
		return err
	}
	newHash, err := service.hashReplacement(ctx, input)
	if err != nil {
		return err
	}
	var keptTokenHash string
	if input.RefreshToken != "" {
		keptTokenHash = service.tokens.Digest(input.RefreshToken)
	}
	result, err := credentials.RunTransaction(ctx, config.Store.InTransaction, func(transaction credentials.Tx) (credentials.Result, error) {
		return service.replace(ctx, transaction, input.UserID, verifiedHash, newHash, keptTokenHash)
	})
	if err != nil {
		if isChangeRefusal(result.Reason, err) {
			return credentials.LogRefused(ctx, config.Logger, refusedChangeEvent, result.Reason, input.UserID, err)
		}
		return err
	}
	credentials.LogAccepted(ctx, config.Logger, "changed password", result)
	return nil
}

func (service *Service) verifyCurrent(ctx context.Context, input Input) (string, error) {
	config := service.config
	user, err := config.Store.UserByID(ctx, input.UserID)
	if err != nil {
		return "", err
	}
	if user == nil || user.Deleted {
		return "", credentials.LogRefused(ctx, config.Logger, refusedChangeEvent, missingUserReason, input.UserID, credentials.ErrUserNotFound)
	}
	verifiedHash := user.PasswordHash
	match, err := config.Passwords.Verify(ctx, input.CurrentPassword, verifiedHash)
	if err != nil {
		return "", err
	}
	if !match.Matches {
		return "", credentials.LogRefused(ctx, config.Logger, refusedChangeEvent, "wrong password", input.UserID, credentials.ErrWrongPassword)
	}
	return verifiedHash, nil
}

func (service *Service) hashReplacement(ctx context.Context, input Input) (string, error) {
	config := service.config
	if err := config.Policy.Validate(ctx, input.NewPassword); err != nil {
		return "", service.passwordError(ctx, input.UserID, err)
	}
	if input.CurrentPassword == input.NewPassword {
		return "", credentials.LogRefused(ctx, config.Logger, refusedChangeEvent, "same password", input.UserID, credentials.ErrSamePassword)
	}
	newHash, err := config.Passwords.Hash(ctx, input.NewPassword)
	if err != nil {
		return "", service.passwordError(ctx, input.UserID, err)
	}
	return newHash, nil
}

func (service *Service) passwordError(ctx context.Context, userID int64, err error) error {
	if password.IsRejected(err) {
		return credentials.LogRefused(ctx, service.config.Logger, refusedChangeEvent, "password rejected", userID, err)
	}
	return err
}

func (service *Service) replace(ctx context.Context, transaction credentials.Tx, userID int64, verifiedHash, newHash, keptTokenHash string) (credentials.Result, error) {
	user, err := transaction.LockUserByID(ctx, userID)
	if err != nil {
		return credentials.Result{}, err
	}
	if user == nil || user.Deleted {
		return credentials.Result{UserID: userID, Reason: missingUserReason}, credentials.ErrUserNotFound
	}
	if user.PasswordHash != verifiedHash {
		return credentials.Result{UserID: userID, Reason: credentialsChangedReason}, credentials.ErrWrongPassword
	}
	timestamp := credentials.NowUTC(service.config.Now)
	if err := transaction.ReplacePasswordHash(ctx, userID, newHash); err != nil {
		return credentials.Result{}, err
	}
	if err := transaction.RevokeSessions(ctx, userID, keptTokenHash, timestamp); err != nil {
		return credentials.Result{}, err
	}
	if err := transaction.DeleteResetTokens(ctx, userID); err != nil {
		return credentials.Result{}, err
	}
	if err := transaction.DeleteResetMail(ctx, user.Email); err != nil {
		return credentials.Result{}, err
	}
	message := outbox.Message{
		Kind:      outbox.KindPasswordChanged,
		Recipient: user.Email,
		ExpiresAt: timestamp.Add(service.config.NoticeLifetime),
	}
	if err := transaction.Enqueue(ctx, message, nil, timestamp); err != nil {
		return credentials.Result{}, err
	}
	return credentials.Result{UserID: userID, Outcome: "password_changed"}, nil
}

func isChangeRefusal(reason string, err error) bool {
	return (reason == missingUserReason && errors.Is(err, credentials.ErrUserNotFound)) ||
		(reason == credentialsChangedReason && errors.Is(err, credentials.ErrWrongPassword))
}
