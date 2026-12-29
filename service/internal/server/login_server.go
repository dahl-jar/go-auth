package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const (
	startTimeout    = 10 * time.Second
	drainTimeout    = 20 * time.Second
	cleanupInterval = time.Hour
	readTimeout     = 6 * time.Second
	headerTimeout   = 2 * time.Second
	writeTimeout    = 30 * time.Second
	idleTimeout     = 30 * time.Second
	maxHeaderBytes  = 1 << 20
)

type Server struct {
	application, metrics *http.Server
	limiter              *ratelimit.Service
	logger               *slog.Logger
	cleanupEvery         time.Duration
}

func Open(ctx context.Context, config settings.Config) (*pgxpool.Pool, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	credentials := url.UserPassword(config.DBUsername, config.DBPassword).String()
	host := net.JoinHostPort(config.DBHost, strconv.Itoa(int(config.DBPort)))
	address := "postgres://" + credentials + "@" + host + "/" + url.PathEscape(config.DBName) + "?sslmode=" + config.DBSSLMode
	options, err := pgxpool.ParseConfig(address)
	if err != nil {
		return nil, fmt.Errorf("database unavailable: %w", err)
	}
	options.MaxConns = config.DBMaxConnections
	options.ConnConfig.ConnectTimeout = startTimeout
	pool, err := pgxpool.NewWithConfig(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("database unavailable: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database unavailable: %w", err)
	}
	return pool, nil
}

func httpServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadTimeout: readTimeout, ReadHeaderTimeout: headerTimeout,
		WriteTimeout: writeTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes,
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

func serve(port *http.Server, listener net.Listener, name string) <-chan error {
	result := make(chan error, 1)
	go func() {
		defer close(result)
		if err := port.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			result <- errors.New(name + " server stopped")
		}
	}()
	return result
}

func (server *Server) Serve(ctx context.Context, app, metrics net.Listener) error {
	worker, stop := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() { defer close(done); server.cleanup(worker) }()
	applicationDone := serve(server.application, app, "application")
	metricsDone := serve(server.metrics, metrics, "metrics")
	var failure error
	select {
	case <-ctx.Done():
	case failure = <-applicationDone:
	case failure = <-metricsDone:
	}
	stop()
	shutdownErr := server.shutdown(ctx)
	applicationErr, metricsErr := <-applicationDone, <-metricsDone
	<-done
	return errors.Join(failure, shutdownErr, applicationErr, metricsErr)
}

func (server *Server) shutdown(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- server.metrics.Shutdown(ctx) }()
	applicationErr := server.application.Shutdown(ctx)
	metricsErr := <-result
	if applicationErr == nil && metricsErr == nil {
		return nil
	}
	_ = server.application.Close()
	_ = server.metrics.Close()
	return errors.New("shutdown incomplete")
}

func (server *Server) cleanup(ctx context.Context) {
	ticker := time.NewTicker(server.cleanupEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			server.purge(ctx)
		}
	}
}

func (server *Server) purge(ctx context.Context) {
	for ctx.Err() == nil {
		count, err := server.limiter.PurgeExpired(ctx)
		if err != nil {
			if ctx.Err() == nil {
				server.logger.ErrorContext(ctx, "rate limit cleanup failed", "error", err)
			}
			return
		}
		if count != purgeBatch {
			return
		}
	}
}
