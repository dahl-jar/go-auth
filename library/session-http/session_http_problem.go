package sessionhttp

import (
	"context"
	"errors"
	"net/http"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
)

const (
	sessionCachePolicy = "no-store"
	contentTypeHeader  = "Content-Type"
	cacheControlHeader = "Cache-Control"
)

func writeCommitted(writer http.ResponseWriter, body []byte) {
	_, _ = writer.Write(body)
}

func (handlers *Handlers) report(request *http.Request, route string, err error) {
	ctx := context.WithoutCancel(request.Context())
	handlers.config.Logger.ErrorContext(ctx, "request failed", "route", route)
	if handlers.config.OnError != nil {
		handlers.config.OnError(ctx, err)
	}
}

func (handlers *Handlers) fail(writer http.ResponseWriter, request *http.Request, route string, err error) {
	cancelled := request.Context().Err() == context.Canceled
	if !cancelled || !errors.Is(err, context.Canceled) {
		handlers.report(request, route, err)
	}
	if !cancelled {
		httpproblem.Write(writer, http.StatusInternalServerError, httpproblem.InternalErrorDetail)
	}
}
