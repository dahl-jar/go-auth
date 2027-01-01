package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/session"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/service/internal/middleware"
	"github.com/dahl-jar/go-auth/service/internal/profile"
	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const (
	readyTimeout       = 2 * time.Second
	purgeBatch         = 1000
	configurationError = "cannot configure login service: %w"
)

func New(config settings.Config, pool *pgxpool.Pool, logger *slog.Logger) (*Server, error) {
	logger = slog.New(requestLog{logger.Handler()})
	service, err := sessions(config, pool, logger)
	if err != nil {
		return nil, fmt.Errorf(configurationError, err)
	}
	limiter, err := limits(config, pool, logger)
	if err != nil {
		return nil, fmt.Errorf(configurationError, err)
	}
	handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{
		Sessions: service, RefreshPath: config.RoutePrefix, TrustedOrigins: config.FrontendOrigins,
		LoginLimit: limiter.Limit(ratelimit.ActionLogin), Logger: logger, OnError: onError(logger, "session"),
	})
	if err != nil {
		return nil, fmt.Errorf(configurationError, err)
	}
	private, observe := metrics()
	application := routes(config, pool, handlers, logger, observe)
	return &Server{application: httpServer(application), metrics: httpServer(private), limiter: limiter, logger: logger, cleanupEvery: cleanupInterval}, nil
}

func sessions(config settings.Config, pool *pgxpool.Pool, logger *slog.Logger) (*session.Service, error) {
	passwords, err := password.NewHasher(password.Config{MaxConcurrentHashes: config.PasswordChecksAtOnce, WriteBcrypt: config.PasswordHash == "bcrypt"})
	if err != nil {
		return nil, err
	}
	issuer, err := accesstoken.NewIssuer(accesstoken.Config{Secret: config.JWTSecret, Issuer: config.JWTIssuer, Audience: config.JWTAudience, Lifetime: config.AccessTokenLifetime})
	if err != nil {
		return nil, err
	}
	return session.NewService(session.Config{
		Store: postgresstore.New(pool), Passwords: passwords, AccessTokens: issuer, TokenHashKey: config.TokenHashKey,
		SessionLifetime: config.SessionLifetime, RememberedLifetime: config.RememberedSessionLifetime, IdleLimit: config.SessionIdleLimit, Logger: logger,
	})
}

func limits(config settings.Config, pool *pgxpool.Pool, logger *slog.Logger) (*ratelimit.Service, error) {
	options := ratelimit.Config{Store: postgresstore.NewRateLimitStore(pool), Logger: logger, OnError: onError(logger, "rate limit"), PurgeBatch: purgeBatch}
	if strings.EqualFold(config.VisitorAddressHeader, "X-Forwarded-For") {
		options.TrustedProxies = config.TrustedProxies
	}
	return ratelimit.NewService(options)
}

func routes(config settings.Config, pool *pgxpool.Pool, handlers *sessionhttp.Handlers, logger *slog.Logger, observe func(string, string, int, time.Duration)) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST "+path.Join(config.RoutePrefix, "login"), handlers.Login())
	mux.Handle("POST "+path.Join(config.RoutePrefix, "refresh"), handlers.Refresh())
	mux.Handle("POST "+path.Join(config.RoutePrefix, "logout"), handlers.Logout())
	mux.Handle("GET "+path.Join(config.RoutePrefix, "profile"), handlers.RequireUser(profile.NewHandler(pool, sessionhttp.UserID, logger)))
	mux.Handle("GET /readyz", ready(pool))
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusOK) })
	handler := middleware.VisitorAddress(config.TrustedProxies, config.VisitorAddressHeader)(mux)
	handler = middleware.CrossOrigin(config.FrontendOrigins)(handler)
	handler = middleware.SecurityHeaders(handler)
	handler = middleware.AccessLog(logger, observe)(handler)
	handler = middleware.RequestID(withID)(handler)
	return middleware.Recover(logger)(handler)
}

func ready(pool *pgxpool.Pool) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		ctx, cancel := context.WithTimeout(request.Context(), readyTimeout)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusOK)
	})
}

func onError(logger *slog.Logger, operation string) func(context.Context, error) {
	return func(ctx context.Context, err error) {
		logger.ErrorContext(ctx, operation+" request failed", "error", err)
	}
}
