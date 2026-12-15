package testsetup

import (
	"crypto/rand"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	accessSecretBytes   = 32
	accessTokenLifetime = time.Hour
)

func newAccessTokenIssuer(tb testing.TB, now func() time.Time) *accesstoken.Issuer {
	tb.Helper()
	issuer, err := accesstoken.NewIssuer(accesstoken.Config{
		Secret:   RandomKey(tb, accessSecretBytes),
		Issuer:   rand.Text(),
		Audience: rand.Text(),
		Lifetime: accessTokenLifetime,
		Now:      now,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return issuer
}

func NewSessionConfig(tb testing.TB, pool *pgxpool.Pool, now func() time.Time) session.Config {
	tb.Helper()
	return session.Config{
		Store:        postgresstore.New(pool),
		Passwords:    NewPasswordHasher(tb, FastPasswordConfig()),
		AccessTokens: newAccessTokenIssuer(tb, now),
		TokenHashKey: RandomKey(tb, opaquetoken.MinKeyBytes),
		Now:          now,
		Logger:       slog.New(slog.DiscardHandler),
	}
}

func NewSessionService(tb testing.TB, config session.Config) *session.Service {
	tb.Helper()
	service, err := session.NewService(config)
	if err != nil {
		tb.Fatal(err)
	}
	return service
}
