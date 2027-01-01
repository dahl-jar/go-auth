package signup

import (
	"cmp"
	"context"
	"log/slog"
	"time"

	emailaddress "github.com/dahl-jar/go-auth/library/email-address"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/dahl-jar/go-auth/library/registration"
)

type Service struct {
	config Config
	tokens *opaquetoken.Hasher
	sealer *opaquetoken.Sealer
}

func NewService(config Config) (*Service, error) {
	config.TokenLifetime = cmp.Or(config.TokenLifetime, defaultTokenLifetime)
	config.LinkCooldown = cmp.Or(config.LinkCooldown, defaultLinkCooldown)
	config.NoticeCooldown = cmp.Or(config.NoticeCooldown, defaultNoticeCooldown)
	config.MinDuration = cmp.Or(config.MinDuration, defaultMinDuration)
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

func (service *Service) Register(ctx context.Context, email string) error {
	if service == nil || service.tokens == nil {
		return registration.ErrUninitialized
	}
	email, err := emailaddress.Normalize(email)
	if err != nil {
		return registration.LogRefused(ctx, service.config.Logger, "refused registration", "invalid email", 0, registration.ErrInvalidEmail)
	}
	start := time.Now()
	result, err := registration.RunTransaction(ctx, service.config.Store.InTransaction, func(transaction registration.Tx) (registration.Result, error) {
		return service.register(ctx, transaction, email)
	})
	remaining := service.config.MinDuration - time.Since(start)
	if err == nil {
		registration.LogAccepted(ctx, service.config.Logger, "accepted registration", result)
	}
	return service.finishRegistration(ctx, remaining, err)
}

func (service *Service) finishRegistration(ctx context.Context, remaining time.Duration, err error) error {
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

func (service *Service) register(ctx context.Context, transaction registration.Tx, email string) (registration.Result, error) {
	user, err := transaction.LockEmail(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	if user != nil {
		if user.Deleted {
			return registration.Result{UserID: user.ID, Outcome: "deleted_ignored"}, nil
		}
		return service.notice(ctx, transaction, *user, email, registration.NowUTC(service.config.Now))
	}
	lastIssuedAt, err := transaction.LastVerificationAt(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	now := registration.NowUTC(service.config.Now)
	if !due(lastIssuedAt, service.config.LinkCooldown, now) {
		return registration.Result{Outcome: "cooldown"}, nil
	}
	allowed, err := transaction.TakeSignupMailToken(ctx, service.tokens.Digest(email), now)
	if err != nil {
		return registration.Result{}, err
	}
	if !allowed {
		return registration.Result{Outcome: "daily_limit"}, nil
	}
	return registration.Result{Outcome: "link_queued"}, service.issue(ctx, transaction, email, now)
}

func due(lastIssuedAt *time.Time, wait time.Duration, now time.Time) bool {
	return lastIssuedAt == nil || !now.Before(lastIssuedAt.Add(wait))
}

func (service *Service) notice(ctx context.Context, transaction registration.Tx, user registration.StoredUser, email string, now time.Time) (registration.Result, error) {
	if !due(user.NoticeAt, service.config.NoticeCooldown, now) {
		return registration.Result{UserID: user.ID, Outcome: "notice_cooldown"}, nil
	}
	if err := transaction.MarkNotice(ctx, user.ID, now); err != nil {
		return registration.Result{}, err
	}
	message := outbox.Message{Kind: outbox.KindSignupAttempt, Recipient: email, ExpiresAt: now.Add(service.config.TokenLifetime)}
	return registration.Result{UserID: user.ID, Outcome: "notice_queued"}, transaction.Enqueue(ctx, message, nil, now)
}

func (service *Service) issue(ctx context.Context, transaction registration.Tx, email string, now time.Time) error {
	token := opaquetoken.New()
	expires := now.Add(service.config.TokenLifetime)
	if err := transaction.InsertVerification(ctx, email, service.tokens.Digest(token), now, expires); err != nil {
		return err
	}
	message := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: email, ExpiresAt: expires}
	sealedToken := service.sealer.Seal(token, message.TokenBinding())
	return transaction.Enqueue(ctx, message, sealedToken, now)
}
