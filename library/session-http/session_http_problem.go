package sessionhttp

import (
	"context"
	"net/http"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
)

const (
	sessionCachePolicy = "no-store"
	contentTypeHeader  = "Content-Type"
	cacheControlHeader = "Cache-Control"
	challengeHeader    = "WWW-Authenticate"
	sessionChallenge   = "Session"
)

func writeProblem(writer http.ResponseWriter, status int, detail string) {
	if status == http.StatusUnauthorized {
		writer.Header().Set(challengeHeader, sessionChallenge)
	}
	httpproblem.Write(writer, status, detail)
}

func writeCommitted(writer http.ResponseWriter, body []byte) {
	_, _ = writer.Write(body)
}

func (handlers *Handlers) report(request *http.Request, route string, err error) {
	ctx := request.Context()
	if ctx.Err() != nil {
		return
	}
	handlers.emitFailure(ctx, route, err)
}

func (handlers *Handlers) reportAlways(request *http.Request, route string, err error) {
	handlers.emitFailure(context.WithoutCancel(request.Context()), route, err)
}

func (handlers *Handlers) emitFailure(ctx context.Context, route string, err error) {
	handlers.config.Logger.ErrorContext(ctx, "request failed", "route", route)
	if handlers.config.OnError != nil {
		handlers.config.OnError(ctx, err)
	}
}

func (handlers *Handlers) fail(writer http.ResponseWriter, request *http.Request, route string, err error) {
	handlers.report(request, route, err)
	if request.Context().Err() != nil {
		return
	}
	writeProblem(writer, http.StatusInternalServerError, httpproblem.InternalErrorDetail)
}
