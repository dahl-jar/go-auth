package testlocks

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

func HasCode(err error, code string) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	return ok && postgresError.Code == code
}

func HasConstraint(err error, name string) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)
	return ok && postgresError.ConstraintName == name
}
