package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
)

const (
	retryAfterHeader          = "Retry-After"
	minimumRetrySeconds int64 = 1
	actionAttribute           = "action"
	reasonAttribute           = "reason"
)

func (service *Service) Limit(action Action) func(http.Handler) http.Handler {
	if service == nil || service.config.Store == nil {
		panic("ratelimit: uninitialized service")
	}
	limit, ok := service.config.Limits[action]
	if !ok {
		panic("ratelimit: unknown action")
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			panic("ratelimit: nil next handler")
		}
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			address, fallback := clientAddress(request, service.config.TrustedProxies)
			ctx := request.Context()
			if fallback != "" {
				service.config.Logger.WarnContext(ctx, "rate limit used fallback address", actionAttribute, string(action), reasonAttribute, fallback)
			}
			key := string(action) + ":" + address
			decision, err := service.config.Store.Take(ctx, key, limit, service.nowUTC())
			if err != nil {
				service.reportStoreFailure(ctx, action, err)
				httpproblem.Write(writer, http.StatusInternalServerError, httpproblem.InternalErrorDetail)
				return
			}
			if !decision.Allowed {
				if ctx.Err() == nil {
					service.config.Logger.WarnContext(ctx, "rate limit exceeded", actionAttribute, string(action))
				}
				writer.Header().Set(retryAfterHeader, retrySeconds(decision.RetryAfter))
				httpproblem.Write(writer, http.StatusTooManyRequests, "Too many requests")
				return
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func (service *Service) reportStoreFailure(ctx context.Context, action Action, err error) {
	if ctx.Err() == context.Canceled && errors.Is(err, context.Canceled) {
		return
	}
	ctx = context.WithoutCancel(ctx)
	service.config.Logger.ErrorContext(ctx, "rate limit store failed", actionAttribute, string(action))
	if service.config.OnError != nil {
		service.config.OnError(ctx, err)
	}
}

func retrySeconds(wait time.Duration) string {
	seconds := minimumRetrySeconds
	if wait > 0 {
		seconds += int64((wait - time.Nanosecond) / time.Second)
	}
	return strconv.FormatInt(seconds, 10)
}
