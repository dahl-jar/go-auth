package postgresstoretest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

type Account struct {
	Name, Email, Hash         string
	Created                   time.Time
	Verified, Deleted, Notice *time.Time
	Version                   int
}

func VerifiedAccount() Account {
	issuedAt := mocks.RegistrationTime()
	return Account{Name: mocks.RegistrationUser, Email: mocks.RegistrationEmail, Hash: mocks.FirstHash, Created: issuedAt, Verified: &issuedAt}
}

func SeedAccount(t *testing.T, ctx context.Context, database testlocks.RowQuerier, user Account) int64 {
	t.Helper()
	var userID int64
	row := database.QueryRow(ctx, mocks.SeedRegistrationUser, user.Name, user.Email, user.Hash, user.Created, user.Verified, user.Deleted, user.Notice, user.Version)
	err := row.Scan(&userID)
	testlogs.Must(t, err)
	return userID
}

func ReadAccount(ctx context.Context, pool *pgxpool.Pool, userID int64) (Account, error) {
	var user Account
	row := pool.QueryRow(ctx, mocks.ReadRegistrationUser, userID)
	err := row.Scan(&user.Name, &user.Email, &user.Hash, &user.Created, &user.Verified, &user.Deleted, &user.Notice, &user.Version)
	return user, err
}

func WantAccount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, userID int64, expected Account) {
	t.Helper()
	user, err := ReadAccount(ctx, pool, userID)
	testlogs.Must(t, err)
	if user.Name != expected.Name || user.Email != expected.Email || user.Hash != expected.Hash || !user.Created.Equal(expected.Created) || user.Version != expected.Version {
		t.Fatal("unexpected account credentials or creation time")
	}
	if !EqualTime(user.Verified, expected.Verified) || !EqualTime(user.Deleted, expected.Deleted) || !EqualTime(user.Notice, expected.Notice) {
		t.Fatal("unexpected account timestamps")
	}
}
