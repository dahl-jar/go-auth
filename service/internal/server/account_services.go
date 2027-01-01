package server

import (
	"context"
	"log/slog"

	accounthttp "github.com/dahl-jar/go-auth/library/account-http"
	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/password"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

type cleanupJob struct {
	name string
	run  func(context.Context) (int64, error)
}

func accounts(config settings.Config, pool *pgxpool.Pool, passwords *password.Hasher, sessions *sessionhttp.Handlers, limits *ratelimit.Service, logger *slog.Logger) (*accounthttp.Handlers, []cleanupJob, error) {
	policy, err := password.NewPolicy(password.PolicyConfig{MinLength: config.PasswordMinLength})
	if err != nil {
		return nil, nil, err
	}
	registration := postgresstore.NewRegistrationStore(pool)
	credentials := postgresstore.NewCredentialStore(pool)
	sealKeys := [][]byte{config.TokenSealKey}
	signupService, err := signup.NewService(signup.Config{
		Store: registration, TokenHashKey: config.TokenHashKey, TokenSealKeys: sealKeys, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	verificationService, err := verification.NewService(verification.Config{
		Store: registration, Passwords: passwords, Policy: policy, TokenHashKey: config.TokenHashKey, PurgeBatch: purgeBatch, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	resetService, err := reset.NewService(reset.Config{
		Store: credentials, Passwords: passwords, Policy: policy, TokenHashKey: config.TokenHashKey, TokenSealKeys: sealKeys, PurgeBatch: purgeBatch, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	changeService, err := change.NewService(change.Config{
		Store: credentials, Passwords: passwords, Policy: policy, TokenHashKey: config.TokenHashKey, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	deletionService, err := deletion.NewService(deletion.Config{
		Store: postgresstore.NewDeletionStore(pool), Passwords: passwords, GracePeriod: config.DeletionGracePeriod, PurgeBatch: purgeBatch, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	handlers, err := accounthttp.NewHandlers(accounthttp.Config{
		Sessions: sessions, Limits: limits, Signup: signupService, Verification: verificationService, Reset: resetService,
		Change: changeService, Deletion: deletionService, Policy: policy, Logger: logger, OnError: onError(logger, "account"),
	})
	if err != nil {
		return nil, nil, err
	}
	jobs := []cleanupJob{
		{"rate limit", limits.PurgeExpired},
		{"verification", verificationService.PurgeExpired},
		{"reset", resetService.PurgeExpired},
		{"deletion", deletionService.PurgeDeleted},
	}
	return handlers, jobs, nil
}
