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

	"github.com/dahl-jar/go-auth/library/outbox"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const (
	startTimeout    = 10 * time.Second
	drainTimeout    = 20 * time.Second
	batchTimeout    = 5 * time.Second
	cleanupInterval = time.Hour
	readTimeout     = 6 * time.Second
	headerTimeout   = 2 * time.Second
	writeTimeout    = 30 * time.Second
	idleTimeout     = 30 * time.Second
	maxHeaderBytes  = 1 << 20
)

type Server struct {
	application, metrics *http.Server
	jobs                 []cleanupJob
	relay                *outbox.Relay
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

func startTask(run func() error) <-chan error {
	result := make(chan error, 1)
	go func() {
		defer close(result)
		result <- run()
	}()
	return result
}

func serve(port *http.Server, listener net.Listener, name string) <-chan error {
	return startTask(func() error {
		if err := port.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			return errors.New(name + " server stopped")
		}
		return nil
	})
}

func (server *Server) Serve(ctx context.Context, app, metrics net.Listener) error {
	worker, stop := context.WithCancel(ctx)
	cleanupDone := startTask(func() error { server.cleanup(worker); return nil })
	relayDone := startTask(func() error {
		err := server.relay.Run(worker)
		if worker.Err() != nil && errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	})
	applicationDone := serve(server.application, app, "application")
	metricsDone := serve(server.metrics, metrics, "metrics")
	var failure error
	select {
	case <-ctx.Done():
	case failure = <-applicationDone:
	case failure = <-metricsDone:
	case failure = <-relayDone:
	}
	stop()
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	shutdownDone := startTask(func() error { return server.shutdown(drain) })
	for _, done := range []<-chan error{shutdownDone, applicationDone, metricsDone, relayDone, cleanupDone} {
		select {
		case err := <-done:
			if done == shutdownDone && err != nil {
				return errors.Join(failure, err, server.forceClose())
			}
			failure = errors.Join(failure, err)
		case <-drain.Done():
			return errors.Join(failure, server.forceClose())
		}
	}
	return failure
}

func (server *Server) shutdown(ctx context.Context) error {
	metricsDone := startTask(func() error { return server.metrics.Shutdown(ctx) })
	applicationErr := server.application.Shutdown(ctx)
	return errors.Join(applicationErr, <-metricsDone)
}

func (server *Server) forceClose() error {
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
	for _, job := range server.jobs {
		if ctx.Err() != nil {
			return
		}
		server.runJob(ctx, job)
	}
}

func (server *Server) runJob(ctx context.Context, job cleanupJob) {
	for ctx.Err() == nil {
		batch, cancel := context.WithTimeout(ctx, batchTimeout)
		count, err := job.run(batch)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				server.logger.ErrorContext(ctx, "cleanup failed", "job", job.name, "error", err)
			}
			return
		}
		if count != purgeBatch {
			return
		}
	}
}
