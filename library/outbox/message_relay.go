package outbox

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

const (
	storeTimeout      = 5 * time.Second
	holdMargin        = 2 * storeTimeout
	deliveryFailed    = "message delivery failed"
	messageKey        = "message_id"
	kindKey           = "kind"
	attemptKey        = "attempt"
	reasonKey         = "reason"
	expiryKey         = "expires_at"
	publisherPanicked = "publisher panicked"
)

var errPublisherPanicked = errors.New(publisherPanicked)

type Relay struct {
	config RelayConfig
	sealer *opaquetoken.Sealer
}

func NewRelay(config RelayConfig) (*Relay, error) {
	config.PollInterval = cmp.Or(config.PollInterval, defaultPollInterval)
	config.InitialRetry = cmp.Or(config.InitialRetry, defaultInitialRetry)
	config.MaxRetry = cmp.Or(config.MaxRetry, defaultMaxRetry)
	config.PublishTimeout = cmp.Or(config.PublishTimeout, defaultPublishTimeout)
	config.PauseAfter = cmp.Or(config.PauseAfter, defaultPauseAfter)
	if config.Jitter == nil {
		config.Jitter = jitter
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	if err := config.validate(); err != nil {
		return nil, err
	}
	sealer, err := opaquetoken.NewSealer(config.TokenSealKeys)
	if err != nil {
		return nil, err
	}
	config.TokenSealKeys = nil
	return &Relay{config: config, sealer: sealer}, nil
}

func (r *Relay) Run(ctx context.Context) error {
	if r == nil || r.config.Store == nil {
		return errors.New("outbox: uninitialized relay")
	}
	hold := Hold{Base: r.config.PublishTimeout + holdMargin, InitialRetry: r.config.InitialRetry, MaxRetry: r.config.MaxRetry}
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		child, cancel := context.WithTimeout(ctx, storeTimeout)
		started := time.Now()
		claim, found, err := r.config.Store.ClaimDue(child, hold)
		claim.Remaining -= time.Since(started)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.config.Logger.WarnContext(ctx, "outbox claim failed")
			found = false
		}
		if !found {
			wait(ctx, r.config.PollInterval)
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.deliver(ctx, claim, &failures); err != nil {
			return err
		}
	}
}

func wait(ctx context.Context, duration time.Duration) {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (r *Relay) deliver(ctx context.Context, claim Claim, failures *int) error {
	if claim.Remaining <= 0 {
		return r.remove(ctx, claim, "deleted expired message", "expired message not deleted")
	}
	if claim.SealedToken != nil {
		token, err := r.sealer.Open(claim.SealedToken, claim.Message.TokenBinding())
		if err != nil {
			r.warn(ctx, claim, "token unreadable")
			return r.retry(ctx, claim)
		}
		claim.Message.Token = token
	}
	child, cancel := context.WithTimeout(ctx, min(r.config.PublishTimeout, claim.Remaining))
	err := r.publish(child, claim.Message)
	childErr := child.Err()
	cancel()
	if err == nil {
		*failures = 0
		return r.remove(context.WithoutCancel(ctx), claim, "published message", "published message not deleted")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	reason := "publisher unavailable"
	switch {
	case errors.Is(err, errPublisherPanicked):
		r.warn(ctx, claim, publisherPanicked)
		return r.retry(ctx, claim)
	case errors.Is(err, ErrMessageRejected):
		r.warn(ctx, claim, "message rejected")
		return r.retry(ctx, claim)
	case errors.Is(childErr, context.DeadlineExceeded):
		reason = "publish timeout"
	}
	r.warn(ctx, claim, reason)
	if err := r.retry(ctx, claim); err != nil {
		return err
	}
	*failures++
	r.pause(ctx, *failures)
	return nil
}

func (r *Relay) remove(ctx context.Context, claim Claim, success, failure string) error {
	child, cancel := context.WithTimeout(ctx, storeTimeout)
	err := r.config.Store.Delete(child, claim.Message.ID)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		r.config.Logger.WarnContext(ctx, failure, messageKey, claim.Message.ID, kindKey, claim.Message.Kind, attemptKey, claim.Attempt)
	} else {
		r.config.Logger.InfoContext(ctx, success, messageKey, claim.Message.ID, kindKey, claim.Message.Kind)
	}
	return nil
}

func (r *Relay) publish(ctx context.Context, message Message) (err error) {
	defer func() {
		if recover() != nil {
			err = errPublisherPanicked
		}
	}()
	return r.config.Publisher.Publish(ctx, message)
}

func (r *Relay) retry(ctx context.Context, claim Claim) error {
	duration := r.spread(r.delay(claim.Attempt))
	child, cancel := context.WithTimeout(ctx, storeTimeout)
	err := r.config.Store.Reschedule(child, claim.Message.ID, claim.Attempt, duration)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		r.warn(ctx, claim, "reschedule failed")
	}
	return nil
}

func (r *Relay) delay(attempt int64) time.Duration {
	wait := r.config.InitialRetry
	for i := int64(1); i < attempt; i++ {
		if wait >= r.config.MaxRetry-wait {
			return r.config.MaxRetry
		}
		wait *= retryFactor
	}
	return wait
}

func (r *Relay) spread(limit time.Duration) time.Duration {
	return min(limit, max(0, r.config.Jitter(limit)))
}

func (r *Relay) pause(ctx context.Context, failures int) {
	if failures < r.config.PauseAfter {
		return
	}
	r.config.Logger.WarnContext(ctx, "relay paused", "failures", failures)
	wait(ctx, r.spread(r.delay(int64(failures-r.config.PauseAfter+1))))
}

func (r *Relay) warn(ctx context.Context, claim Claim, reason string) {
	r.config.Logger.WarnContext(ctx, deliveryFailed, reasonKey, reason, messageKey, claim.Message.ID, kindKey, claim.Message.Kind, attemptKey, claim.Attempt)
}
