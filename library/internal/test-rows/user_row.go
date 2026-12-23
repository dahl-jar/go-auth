package testrows

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
)

//go:embed queries/read_users.sql
var ReadUsersQuery string

//go:embed queries/read_user_password.sql
var readUserPasswordQuery string

//go:embed queries/update_user_password_hash.sql
var UpdateUserPasswordHashQuery string

type UserRow struct {
	ID                int64
	Username          string
	Email             string
	Hash              string
	CredentialVersion int
	Created           time.Time
	Verified          *time.Time
	Deleted           *time.Time
	Notice            *time.Time
}

func ReadUsers(tb testing.TB, ctx context.Context, pool *pgxpool.Pool) []UserRow {
	tb.Helper()
	return readAll[UserRow](tb, ctx, pool, ReadUsersQuery)
}

func EqualUserRow(first, second UserRow) bool {
	return first.ID == second.ID &&
		first.Username == second.Username &&
		first.Email == second.Email &&
		first.Hash == second.Hash &&
		first.CredentialVersion == second.CredentialVersion &&
		first.Created.Equal(second.Created) &&
		postgresstoretest.EqualTime(first.Verified, second.Verified) &&
		postgresstoretest.EqualTime(first.Deleted, second.Deleted) &&
		postgresstoretest.EqualTime(first.Notice, second.Notice)
}

func ReadUserPassword(tb testing.TB, ctx context.Context, pool *pgxpool.Pool, userID int64) (string, int) {
	tb.Helper()
	var hash string
	var credentialVersion int
	if err := pool.QueryRow(ctx, readUserPasswordQuery, userID).Scan(&hash, &credentialVersion); err != nil {
		tb.Fatal(err)
	}
	return hash, credentialVersion
}
