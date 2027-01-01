package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "golang.org/x/crypto/x509roots/fallback"

	"github.com/dahl-jar/go-auth/service/internal/server"
	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const closeTimeout = 4 * time.Second

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	config, err := settings.Read(os.LookupEnv)
	if err != nil {
		logger.Error(err.Error())
		return 1
	}
	pool, err := server.Open(ctx, config)
	if err != nil {
		logger.Error(err.Error())
		return 1
	}
	status := 0
	service, err := server.New(config, pool, logger, nil, 0)
	if err == nil {
		err = listen(ctx, config, service)
	}
	if err != nil {
		logger.Error(err.Error())
		status = 1
	}
	if err := closePool(pool); err != nil {
		logger.Error(err.Error())
		status = 1
	}
	return status
}

func listen(ctx context.Context, config settings.Config, service *server.Server) error {
	var network net.ListenConfig
	application, err := network.Listen(ctx, "tcp", config.ListenAddress)
	if err != nil {
		return errors.New("cannot listen on LISTEN_ADDRESS")
	}
	metrics, err := network.Listen(ctx, "tcp", config.MetricsAddress)
	if err != nil {
		_ = application.Close()
		return errors.New("cannot listen on METRICS_ADDRESS")
	}
	return service.Serve(ctx, application, metrics)
}

func closePool(pool *pgxpool.Pool) error {
	done := make(chan struct{})
	go func() { pool.Close(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(closeTimeout):
		return errors.New("database close timed out")
	}
}
