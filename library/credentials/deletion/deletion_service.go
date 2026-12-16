package deletion

import (
	"cmp"
	"context"
	"log/slog"
	"time"

	"github.com/dahl-jar/go-auth/library/credentials"
	"github.com/dahl-jar/go-auth/library/outbox"
)

const refusedDeletionEvent = "refused account deletion"

type Service struct{ config Config }

func NewService(config Config) (*Service, error) {
	config.GracePeriod = cmp.Or(config.GracePeriod, defaultGracePeriod)
	config.NoticeLifetime = cmp.Or(config.NoticeLifetime, defaultNoticeLifetime)
	config.PurgeBatch = cmp.Or(config.PurgeBatch, defaultPurgeBatch)
	if config.Now == nil {
		config.Now = time.Now
	}
	config.Logger = cmp.Or(config.Logger, slog.Default())
	if err := config.validate(); err != nil {
		return nil, err
	}
	return &Service{config: config}, nil
}

func (service *Service) Delete(ctx context.Context, input Input) error {
	if service == nil || service.config.Store == nil {
		return credentials.ErrUninitialized
	}
	config := service.config
	verifiedHash, err := credentials.VerifyCurrentPassword(ctx, credentials.PasswordCheck{
		Users:           config.Store,
		Passwords:       config.Passwords,
		Logger:          config.Logger,
		RefusedEvent:    refusedDeletionEvent,
		UserID:          input.UserID,
		CurrentPassword: input.CurrentPassword,
	})
	if err != nil {
		return err
	}

	var result credentials.Result
	err = config.Store.InTransaction(ctx, func(transaction Tx) error {
		var workError error
		result, workError = service.deleteAccount(ctx, transaction, input.UserID, verifiedHash)
		return workError
	})
	if err != nil {
		if credentials.IsLockedRefusal(result.Reason, err) {
			return credentials.LogRefused(ctx, config.Logger, refusedDeletionEvent, result.Reason, input.UserID, err)
		}
		return err
	}
	credentials.LogAccepted(ctx, config.Logger, "deleted account", result)
	return nil
}

func (service *Service) deleteAccount(ctx context.Context, transaction Tx, userID int64, verifiedHash string) (credentials.Result, error) {
	user, err := transaction.LockUserByID(ctx, userID)
	switch {
	case err != nil:
		return credentials.Result{}, err
	case user == nil || user.Deleted:
		return credentials.Result{UserID: userID, Reason: credentials.MissingUserReason}, credentials.ErrUserNotFound
	case user.PasswordHash != verifiedHash:
		return credentials.Result{UserID: userID, Reason: credentials.CredentialsChangedReason}, credentials.ErrWrongPassword
	}

	timestamp := credentials.NowUTC(service.config.Now)
	if err := transaction.MarkUserDeleted(ctx, userID, timestamp); err != nil {
		return credentials.Result{}, err
	}
	if err := transaction.RevokeSessions(ctx, userID, "", timestamp); err != nil {
		return credentials.Result{}, err
	}
	err = transaction.DeleteResetMail(ctx, userID)
	if err != nil {
		return credentials.Result{}, err
	}
	err = transaction.DeleteResetTokens(ctx, userID)
	if err != nil {
		return credentials.Result{}, err
	}
	_, err = transaction.Enqueue(ctx, outbox.Message{
		Kind:      outbox.KindAccountDeleted,
		Recipient: user.Email,
		ExpiresAt: timestamp.Add(service.config.NoticeLifetime),
	}, nil, timestamp)
	if err != nil {
		return credentials.Result{}, err
	}
	return credentials.Result{UserID: userID, Outcome: outbox.KindAccountDeleted}, nil
}

func (service *Service) PurgeDeleted(ctx context.Context) (int64, error) {
	if service == nil || service.config.Store == nil {
		return 0, credentials.ErrUninitialized
	}
	config := service.config
	deletedBefore := credentials.NowUTC(config.Now).Add(-config.GracePeriod)
	count, err := config.Store.DeleteUsersDeletedBefore(ctx, deletedBefore, config.PurgeBatch)
	if err != nil {
		return 0, err
	}
	config.Logger.InfoContext(ctx, "purged deleted accounts", "count", count)
	return count, nil
}
