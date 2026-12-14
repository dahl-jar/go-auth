package sessionhttp

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	sessionCachePolicy = "no-store"
	contentTypeHeader  = "Content-Type"
	cacheControlHeader = "Cache-Control"
)

type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func writeProblem(writer http.ResponseWriter, status int, detail string) {
	body := marshalScalarProblem(problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	})
	header := writer.Header()
	header.Set(contentTypeHeader, "application/problem+json")
	header.Set(cacheControlHeader, sessionCachePolicy)
	if status == http.StatusUnauthorized {
		header.Set("WWW-Authenticate", "Session")
	}
	writer.WriteHeader(status)
	writeCommitted(writer, body)
}

func marshalScalarProblem(details problem) []byte {
	body, _ := json.Marshal(details)
	return body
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
	writeProblem(writer, http.StatusInternalServerError, "An unexpected error occurred")
}
