package testlocks

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func ClosePool(t *testing.T, pool *pgxpool.Pool) error {
	t.Helper()
	pool.Close()
	connection, err := pool.Acquire(t.Context())
	if err == nil {
		connection.Release()
		t.Fatal("closed pool accepted acquisition")
	}
	return err
}
