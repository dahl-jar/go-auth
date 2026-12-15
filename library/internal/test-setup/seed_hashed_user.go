package testsetup

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/session"
)

type SeededUser struct {
	ID    int64
	User  postgresstoretest.User
	Input session.LoginInput
}

func SeedHashedUser(
	tb testing.TB,
	pool *pgxpool.Pool,
	hasher *password.Hasher,
	plaintext string,
	buildUser func(string) postgresstoretest.User,
) SeededUser {
	tb.Helper()
	hash, err := hasher.Hash(tb.Context(), plaintext)
	if err != nil {
		tb.Fatal(err)
	}
	user := buildUser(hash)
	userID := postgresstoretest.InsertUser(tb, pool, user)
	return SeededUser{
		ID:    userID,
		User:  user,
		Input: session.LoginInput{Identifier: user.Username, Password: plaintext},
	}
}
