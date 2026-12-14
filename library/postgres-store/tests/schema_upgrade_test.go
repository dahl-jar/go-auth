package postgresstoretests

import (
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldUpgradeSchema(t *testing.T) {
	const emailCheck = "chk_app_user_email_lower"
	user := postgresstoretest.User{Username: mocks.RegistrationUser, Email: mocks.MixedEmail, PasswordHash: mocks.FirstHash}
	scripts := upgrades(t)
	t.Run("should normalize existing addresses on repeated upgrades", func(t *testing.T) {
		pool, want := baselinePool(t, user)
		var err error

	upgrades:
		for _, name := range scripts[1:] {
			script := scriptText(t, name)
			for range upgradeRuns {
				_, err = pool.Exec(t.Context(), script)
				if err != nil {
					break upgrades
				}
			}
		}

		check(t, err)
		wantEmail(t, pool, mocks.RegistrationEmail)
		wantNoEmail(t, pool, mocks.MixedEmail)
		upgradedCatalog := catalog(t, pool)
		if !slices.Equal(upgradedCatalog, want) {
			t.Fatal("upgrade differs from fresh schema")
		}
	})
	t.Run("should preserve both addresses on collision", func(t *testing.T) {
		pool := collisionPool(t, scripts, user)
		script := scriptText(t, scripts[len(scripts)-1])

		_, err := pool.Exec(t.Context(), script)

		postgresError, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || postgresError.Code != mocks.DuplicateKey {
			t.Fatalf("expected unique violation, upgradedCatalog %v", err)
		}
		wantEmail(t, pool, mocks.MixedEmail)
		wantEmail(t, pool, mocks.RegistrationEmail)
	})
	t.Run("should reject capital letters on a fresh schema", func(t *testing.T) {
		pool := postgresstoretest.NewPool(t)
		now := mocks.RegistrationTime()

		_, err := pool.Exec(t.Context(), mocks.SeedRegistrationUser, user.Username, user.Email, user.PasswordHash, now, nil, nil, nil, 0)

		wantConstraint(t, err, emailCheck)
	})
}
