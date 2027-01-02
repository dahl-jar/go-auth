package middleware

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
	"uuid"
)

const (
	requestHeader  = "X-Request-Id"
	requestPattern = "^[A-Za-z0-9-]{1,64}$"
	unknownRoute   = "unknown"
	otherMethod    = "OTHER"
	serverFailure  = `{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal server error"}`
)

type response struct {
	http.ResponseWriter
	status int
}

func (reply *response) WriteHeader(status int) {
	if reply.status != 0 {
		return
	}
	if status >= http.StatusOK || status == http.StatusSwitchingProtocols {
		reply.status = status
	}
	reply.ResponseWriter.WriteHeader(status)
}

func (reply *response) Write(body []byte) (int, error) {
	if reply.status == 0 {
		reply.status = http.StatusOK
	}
	return reply.ResponseWriter.Write(body)
}

func (reply *response) Unwrap() http.ResponseWriter { return reply.ResponseWriter }

func (reply *response) Flush() {
	if reply.status == 0 {
		reply.status = http.StatusOK
	}
	if err := http.NewResponseController(reply.ResponseWriter).Flush(); err != nil {
		return
	}
}

func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			reply := &response{ResponseWriter: writer}
			defer func(ctx context.Context) {
				switch failure := recover(); failure {
				case nil:
					return
				case http.ErrAbortHandler:
					panic(http.ErrAbortHandler)
				default:
					reply.handlePanic(ctx, logger, failure)
				}
			}(request.Context())
			next.ServeHTTP(reply, request)
		})
	}
}

func (reply *response) handlePanic(ctx context.Context, logger *slog.Logger, failure any) {
	header := reply.Header()
	if identifier := header.Get(requestHeader); identifier != "" {
		logger = logger.With("requestId", identifier)
	}
	logger.ErrorContext(ctx, "request panicked", "panicType", fmt.Sprintf("%T", failure), "stack", string(debug.Stack()))
	if reply.status != 0 {
		panic(http.ErrAbortHandler)
	}
	header.Del("Set-Cookie")
	header.Del("Content-Length")
	header.Del("Content-Encoding")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/problem+json")
	reply.WriteHeader(http.StatusInternalServerError)
	if _, err := reply.Write([]byte(serverFailure)); err != nil {
		return
	}
}

func RequestID(withID func(context.Context, string) context.Context) func(http.Handler) http.Handler {
	pattern := regexp.MustCompile(requestPattern)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			values := request.Header.Values(requestHeader)
			var identifier string
			if len(values) == 1 && pattern.MatchString(values[0]) {
				identifier = values[0]
			} else {
				identifier = uuid.New().String()
			}
			writer.Header().Set(requestHeader, identifier)
			next.ServeHTTP(writer, request.WithContext(withID(request.Context(), identifier)))
		})
	}
}

func AccessLog(logger *slog.Logger, observe func(route, method string, status int, duration time.Duration)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			start := time.Now()
			reply, wrapped := writer.(*response)
			if !wrapped {
				reply = &response{ResponseWriter: writer}
			}
			fallback := http.StatusInternalServerError
			defer func(ctx context.Context) {
				duration := time.Since(start)
				route := requestRoute(request.Pattern)
				method := request.Method
				switch method {
				case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions:
				default:
					method = otherMethod
				}
				status := reply.status
				if status == 0 {
					status = fallback
				}
				observe(route, method, status, duration)
				logger.InfoContext(ctx, "request finished", "route", route, "method", method, "status", status, "durationSeconds", duration.Seconds())
			}(request.Context())
			next.ServeHTTP(reply, request)
			fallback = http.StatusOK
		})
	}
}

func requestRoute(pattern string) string {
	if pattern == "" {
		return unknownRoute
	}
	if _, path, found := strings.Cut(pattern, " "); found {
		return path
	}
	return pattern
}
