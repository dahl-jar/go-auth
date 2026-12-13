package signup

import (
	"cmp"
	"context"
	"log/slog"
	"time"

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

func (s *Service) Register(ctx context.Context, email string) error {
	if s == nil || s.tokens == nil {
		return registration.ErrUninitialized
	}
	email, err := normalizeEmail(email)
	if err != nil {
		return registration.LogRefused(ctx, s.config.Logger, "refused registration", "invalid email", 0, err)
	}
	start := time.Now()
	r, err := registration.RunTransaction(ctx, s.config.Store.InTransaction, func(tx registration.Tx) (registration.Result, error) {
		return s.register(ctx, tx, email)
	})
	if err := s.finishRegistration(ctx, start, err); err != nil {
		return err
	}
	registration.LogAccepted(ctx, s.config.Logger, "accepted registration", r)
	return nil
}

func (s *Service) finishRegistration(ctx context.Context, start time.Time, err error) error {
	if remaining := s.config.MinDuration - time.Since(start); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	return err
}

func (s *Service) register(ctx context.Context, tx registration.Tx, email string) (registration.Result, error) {
	user, err := tx.LockEmail(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	if user != nil {
		if user.Deleted {
			return registration.Result{UserID: user.ID, Outcome: "deleted_ignored"}, nil
		}
		return s.notice(ctx, tx, *user, email, registration.NowUTC(s.config.Now))
	}
	last, err := tx.LastVerificationAt(ctx, email)
	if err != nil {
		return registration.Result{}, err
	}
	now := registration.NowUTC(s.config.Now)
	if !due(last, s.config.LinkCooldown, now) {
		return registration.Result{Outcome: "cooldown"}, nil
	}
	return registration.Result{Outcome: "link_queued"}, s.issue(ctx, tx, email, now)
}

func due(last *time.Time, wait time.Duration, now time.Time) bool {
	return last == nil || !now.Before(last.Add(wait))
}

func (s *Service) notice(ctx context.Context, tx registration.Tx, user registration.StoredUser, email string, now time.Time) (registration.Result, error) {
	if !due(user.NoticeAt, s.config.NoticeCooldown, now) {
		return registration.Result{UserID: user.ID, Outcome: "notice_cooldown"}, nil
	}
	if err := tx.MarkNotice(ctx, user.ID, now); err != nil {
		return registration.Result{}, err
	}
	message := outbox.Message{Kind: outbox.KindSignupAttempt, Recipient: email, ExpiresAt: now.Add(s.config.TokenLifetime)}
	return registration.Result{UserID: user.ID, Outcome: "notice_queued"}, tx.Enqueue(ctx, message, nil, now)
}

func (s *Service) issue(ctx context.Context, tx registration.Tx, email string, now time.Time) error {
	token := opaquetoken.New()
	expires := now.Add(s.config.TokenLifetime)
	if err := tx.InsertVerification(ctx, email, s.tokens.Digest(token), now, expires); err != nil {
		return err
	}
	message := outbox.Message{Kind: outbox.KindEmailVerification, Recipient: email, ExpiresAt: expires}
	sealed := s.sealer.Seal(token, message.TokenBinding())
	return tx.Enqueue(ctx, message, sealed, now)
}
