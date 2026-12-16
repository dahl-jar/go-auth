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

func (relay *Relay) Run(ctx context.Context) error {
	if relay == nil || relay.config.Store == nil {
		return errors.New("outbox: uninitialized relay")
	}
	hold := Hold{Base: relay.config.PublishTimeout + holdMargin, InitialRetry: relay.config.InitialRetry, MaxRetry: relay.config.MaxRetry}
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		claimContext, cancel := context.WithTimeout(ctx, storeTimeout)
		claimStarted := time.Now()
		claim, found, err := relay.config.Store.ClaimDue(claimContext, hold)
		claim.Remaining -= time.Since(claimStarted)
		cancel()
		if err != nil {
			relay.claimFailed(ctx)
			continue
		}
		if !found {
			wait(ctx, relay.config.PollInterval)
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := relay.deliver(ctx, claim, &failures); err != nil {
			return err
		}
	}
}

func (relay *Relay) claimFailed(ctx context.Context) {
	if ctx.Err() == nil {
		relay.config.Logger.WarnContext(ctx, "outbox claim failed")
		wait(ctx, relay.config.PollInterval)
	}
}

func (relay *Relay) confirmClaim(ctx context.Context, claim Claim) bool {
	checkContext, cancel := context.WithTimeout(ctx, storeTimeout)
	current, err := relay.config.Store.ConfirmClaim(checkContext, claim.Message.ID, claim.Attempt)
	cancel()
	if err != nil {
		relay.claimFailed(ctx)
		return false
	}
	if !current {
		relay.config.Logger.InfoContext(ctx, "message withdrawn", messageKey, claim.Message.ID, kindKey, claim.Message.Kind)
	}
	return current
}

func wait(ctx context.Context, duration time.Duration) {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (relay *Relay) deliver(ctx context.Context, claim Claim, failures *int) error {
	if claim.Remaining <= 0 {
		return relay.removeExpired(ctx, claim)
	}
	if claim.SealedToken != nil {
		token, err := relay.sealer.Open(claim.SealedToken, claim.Message.TokenBinding())
		if err != nil {
			relay.warn(ctx, claim, "token unreadable")
			return relay.retry(ctx, claim)
		}
		claim.Message.Token = token
	}
	started := time.Now()
	if !relay.confirmClaim(ctx, claim) {
		return ctx.Err()
	}
	claim.Remaining -= time.Since(started)
	if claim.Remaining <= 0 {
		return relay.removeExpired(ctx, claim)
	}
	return relay.send(ctx, claim, failures)
}

func (relay *Relay) removeExpired(ctx context.Context, claim Claim) error {
	return relay.remove(ctx, claim, "deleted expired message", "expired message not deleted")
}

func (relay *Relay) send(ctx context.Context, claim Claim, failures *int) error {
	publishContext, cancel := context.WithTimeout(ctx, min(relay.config.PublishTimeout, claim.Remaining))
	err := relay.publish(publishContext, claim.Message)
	publishError := publishContext.Err()
	cancel()
	if err == nil {
		*failures = 0
		return relay.remove(context.WithoutCancel(ctx), claim, "published message", "published message not deleted")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	reason := "publisher unavailable"
	switch {
	case errors.Is(err, errPublisherPanicked):
		relay.warn(ctx, claim, publisherPanicked)
		return relay.retry(ctx, claim)
	case errors.Is(err, ErrMessageRejected):
		relay.warn(ctx, claim, "message rejected")
		return relay.retry(ctx, claim)
	case errors.Is(publishError, context.DeadlineExceeded):
		reason = "publish timeout"
	}
	relay.warn(ctx, claim, reason)
	if err := relay.retry(ctx, claim); err != nil {
		return err
	}
	*failures++
	relay.pause(ctx, *failures)
	return nil
}

func (relay *Relay) remove(ctx context.Context, claim Claim, success, failure string) error {
	deleteContext, cancel := context.WithTimeout(ctx, storeTimeout)
	err := relay.config.Store.Delete(deleteContext, claim.Message.ID)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		relay.config.Logger.WarnContext(ctx, failure, messageKey, claim.Message.ID, kindKey, claim.Message.Kind, attemptKey, claim.Attempt)
	} else {
		relay.config.Logger.InfoContext(ctx, success, messageKey, claim.Message.ID, kindKey, claim.Message.Kind)
	}
	return nil
}

func (relay *Relay) publish(ctx context.Context, message Message) (err error) {
	defer func() {
		if recover() != nil {
			err = errPublisherPanicked
		}
	}()
	return relay.config.Publisher.Publish(ctx, message)
}

func (relay *Relay) retry(ctx context.Context, claim Claim) error {
	duration := relay.spread(relay.delay(claim.Attempt))
	retryContext, cancel := context.WithTimeout(ctx, storeTimeout)
	err := relay.config.Store.Reschedule(retryContext, claim.Message.ID, claim.Attempt, duration)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		relay.warn(ctx, claim, "reschedule failed")
	}
	return nil
}

func (relay *Relay) delay(attempt int64) time.Duration {
	retryDelay := relay.config.InitialRetry
	for i := int64(1); i < attempt; i++ {
		if retryDelay >= relay.config.MaxRetry-retryDelay {
			return relay.config.MaxRetry
		}
		retryDelay *= retryFactor
	}
	return retryDelay
}

func (relay *Relay) spread(limit time.Duration) time.Duration {
	return min(limit, max(0, relay.config.Jitter(limit)))
}

func (relay *Relay) pause(ctx context.Context, failures int) {
	if failures < relay.config.PauseAfter {
		return
	}
	relay.config.Logger.WarnContext(ctx, "relay paused", "failures", failures)
	wait(ctx, relay.spread(relay.delay(int64(failures-relay.config.PauseAfter+1))))
}

func (relay *Relay) warn(ctx context.Context, claim Claim, reason string) {
	relay.config.Logger.WarnContext(ctx, deliveryFailed, reasonKey, reason, messageKey, claim.Message.ID, kindKey, claim.Message.Kind, attemptKey, claim.Attempt)
}
