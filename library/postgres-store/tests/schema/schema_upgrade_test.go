package schematests

import (
	"slices"
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testrows "github.com/dahl-jar/go-auth/library/internal/test-rows"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	"github.com/dahl-jar/go-auth/library/postgres-store/tests/mocks"
)

func TestShouldUpgradeSchema(t *testing.T) {
	const emailCheck = "chk_app_user_email_lower"
	user := postgresstoretest.User{Username: mocks.RegistrationUser, Email: mocks.MixedEmail, PasswordHash: mocks.FirstHash}
	scripts := postgresstoretest.Upgrades(t)
	t.Run("should group tokens by session", func(t *testing.T) {
		pool, script := oldSessions(t, scripts, user)

		postgresstoretest.Execute(t, t.Context(), pool, script)

		wantSessionGroups(t, testrows.ReadRefreshTokens(t, t.Context(), pool))
	})
	t.Run("should preserve session IDs on repeated upgrade", func(t *testing.T) {
		pool, script, previous := upgradedSessions(t, scripts, user)

		postgresstoretest.Execute(t, t.Context(), pool, script)

		testrows.WantRefreshTokens(t, testrows.ReadRefreshTokens(t, t.Context(), pool), previous...)
	})
	t.Run("should keep sessions together after rollback", func(t *testing.T) {
		pool, script, previous := upgradedSessions(t, scripts, user)
		postgresstoretest.Execute(t, t.Context(), pool, mocks.RotateOldSession)

		postgresstoretest.Execute(t, t.Context(), pool, script)

		wantRotatedSession(t, testrows.ReadRefreshTokens(t, t.Context(), pool), previous)
	})
	t.Run("should preserve fixed ends across rollback", func(t *testing.T) {
		pool, sessionIDs, previous := upgradedSessions(t, scripts, user)
		expiry := postgresstoretest.ScriptText(t, expiryUpgrade)
		ctx := t.Context()
		postgresstoretest.Execute(t, ctx, pool, expiry)
		postgresstoretest.Execute(t, ctx, pool, mocks.ExtendSessionEnd)
		postgresstoretest.Execute(t, ctx, pool, mocks.RotateOldSession)
		postgresstoretest.Execute(t, ctx, pool, sessionIDs)

		postgresstoretest.Execute(t, ctx, pool, expiry)

		wantFixedEnds(t, pool, len(previous)+1)
	})
	t.Run("should normalize existing addresses on repeated upgrades", func(t *testing.T) {
		pool, want := baselinePool(t, scripts[0], user)
		var err error

	upgrades:
		for _, name := range scripts[1:] {
			script := postgresstoretest.ScriptText(t, name)
			for range upgradeRuns {
				_, err = pool.Exec(t.Context(), script)
				if err != nil {
					break upgrades
				}
			}
		}

		testlogs.Must(t, err)
		wantEmail(t, pool, mocks.RegistrationEmail)
		wantNoEmail(t, pool, mocks.MixedEmail)
		upgradedCatalog := catalog(t, pool)
		if !slices.Equal(upgradedCatalog, want) {
			t.Fatal("upgrade differs from fresh schema")
		}
	})
	t.Run("should preserve both addresses on collision", func(t *testing.T) {
		pool := collisionPool(t, scripts, user)
		script := postgresstoretest.ScriptText(t, registrationUpgrade)

		_, err := pool.Exec(t.Context(), script)

		if !testlocks.HasCode(err, mocks.DuplicateKey) {
			t.Fatalf("expected unique violation, got %v", err)
		}
		wantEmail(t, pool, mocks.MixedEmail)
		wantEmail(t, pool, mocks.RegistrationEmail)
	})
	t.Run("should reject capital letters on a fresh schema", func(t *testing.T) {
		pool := postgresstoretest.NewPool(t)
		now := mocks.RegistrationTime()

		_, err := pool.Exec(t.Context(), mocks.SeedRegistrationUser, user.Username, user.Email, user.PasswordHash, now, nil, nil, nil, 0)

		postgresstoretest.WantConstraint(t, err, emailCheck)
	})
}
