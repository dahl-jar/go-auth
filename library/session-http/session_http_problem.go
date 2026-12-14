package sessionhttp

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	problemContentType = "application/problem+json"
	problemType        = "about:blank"
	sessionCachePolicy = "no-store"
	authenticateHeader = "WWW-Authenticate"
	sessionChallenge   = "Session"
	contentTypeHeader  = "Content-Type"
	cacheControlHeader = "Cache-Control"
	routeAttribute     = "route"
)

type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func writeProblem(w http.ResponseWriter, status int, detail string) {
	body := marshalScalarProblem(problem{
		Type:   problemType,
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	})
	header := w.Header()
	header.Set(contentTypeHeader, problemContentType)
	header.Set(cacheControlHeader, sessionCachePolicy)
	if status == http.StatusUnauthorized {
		header.Set(authenticateHeader, sessionChallenge)
	}
	w.WriteHeader(status)
	writeCommitted(w, body)
}

func marshalScalarProblem(p problem) []byte {
	body, _ := json.Marshal(p)
	return body
}

func writeCommitted(w http.ResponseWriter, body []byte) {
	_, _ = w.Write(body)
}

func (h *Handlers) report(r *http.Request, route string, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	h.emitFailure(ctx, route, err)
}

func (h *Handlers) reportAlways(r *http.Request, route string, err error) {
	h.emitFailure(context.WithoutCancel(r.Context()), route, err)
}

func (h *Handlers) emitFailure(ctx context.Context, route string, err error) {
	h.config.Logger.ErrorContext(ctx, "request failed", routeAttribute, route)
	if h.config.OnError != nil {
		h.config.OnError(ctx, err)
	}
}

func (h *Handlers) fail(w http.ResponseWriter, r *http.Request, route string, err error) {
	h.report(r, route, err)
	if r.Context().Err() != nil {
		return
	}
	writeProblem(w, http.StatusInternalServerError, "An unexpected error occurred")
}
