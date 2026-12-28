package opaquetokentests

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"
)

func TestShouldRejectInvalidSealKeys(t *testing.T) {
	t.Parallel()
	const (
		empty = "opaquetoken: seal key list is empty"
		size  = "opaquetoken: seal key requires exactly 32 bytes"
	)

	for _, tc := range []struct {
		name string
		keys [][]byte
		want string
	}{
		{"should reject an empty list", [][]byte{}, empty},
		{"should reject a short key", [][]byte{testsetup.RandomKey(t, wantSealKeyBytes-1)}, size},
		{"should reject a long fallback key", [][]byte{testsetup.RandomKey(t, wantSealKeyBytes), testsetup.RandomKey(t, wantSealKeyBytes+1)}, size},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sealer, err := opaquetoken.NewSealer(tc.keys)

			if sealer != nil || err == nil || err.Error() != tc.want {
				t.Errorf("expected nil sealer and %q, got error %v", tc.want, err)
			}
		})
	}
}

func TestShouldSealWithFreshNonces(t *testing.T) {
	t.Parallel()
	sealer := testsetup.NewRandomTokenSealer(t)
	token := opaquetoken.New()

	first := sealer.Seal(token, mocks.Binding)
	second := sealer.Seal(token, mocks.Binding)

	wantFreshNonces(t, token, first, second)
}

func TestShouldOpenTokensAcrossKeyRotation(t *testing.T) {
	t.Parallel()
	fixture := newRotationFixture(t)
	t.Run("should read the old token with the fallback key", func(t *testing.T) {
		t.Parallel()
		reader := fixture.rotated

		opened, err := reader.Open(fixture.oldToken, mocks.Binding)

		wantOpenedToken(t, opened, err, fixture.token)
	})
	t.Run("should read the fresh token with the new key", func(t *testing.T) {
		t.Parallel()
		reader := fixture.newReader

		opened, err := reader.Open(fixture.freshToken, mocks.Binding)

		wantOpenedToken(t, opened, err, fixture.token)
	})
}

func TestShouldRejectInvalidSealedTokens(t *testing.T) {
	t.Parallel()
	t.Run("should describe the invalid token error", func(t *testing.T) {
		t.Parallel()
		const expected = "opaquetoken: sealed token invalid"

		message := opaquetoken.ErrSealInvalid.Error()

		if message != expected {
			t.Fatalf("invalid token error = %q, want %q", message, expected)
		}
	})
	sealer := testsetup.NewRandomTokenSealer(t)
	sealed := sealer.Seal(opaquetoken.New(), mocks.Binding)

	opened, err := sealer.Open(sealed, mocks.OtherRecipient)

	wantInvalidSeal(t, opened, err)
}

func TestShouldPanicOnUninitializedSealer(t *testing.T) {
	t.Parallel()
	const expected = "opaquetoken: uninitialized sealer"
	token := opaquetoken.New()
	t.Run("should panic when sealing with a nil sealer", func(t *testing.T) {
		t.Parallel()
		var sealer *opaquetoken.Sealer

		value := capturePanic(func() { sealer.Seal(token, mocks.Binding) })

		wantPanic(t, value, expected)
	})
	t.Run("should panic when opening with a zero sealer", func(t *testing.T) {
		t.Parallel()
		sealer := &opaquetoken.Sealer{}

		value := capturePanic(func() { sealer.Open(nil, mocks.Binding) })

		wantPanic(t, value, expected)
	})
}

func TestShouldOmitSealKeysFromLogs(t *testing.T) {
	t.Parallel()
	const message = "sealed token"
	keys := [][]byte{testsetup.RandomKey(t, wantSealKeyBytes), testsetup.RandomKey(t, wantSealKeyBytes)}
	sealer := testsetup.NewTokenSealer(t, keys...)
	var output bytes.Buffer
	logger := testlogs.NewJSONLogger(&output, slog.LevelInfo)

	logger.Info(message, "sealer", sealer)

	wantPrivateLog(t, output.Bytes(), message, keys)
}

func markedSealer(t *testing.T) (sealer *opaquetoken.Sealer, keyWord string) {
	t.Helper()
	key := bytes.Repeat([]byte("A"), opaquetoken.SealKeyBytes)
	return testsetup.NewTokenSealer(t, key), fmt.Sprint(binary.NativeEndian.Uint32(key))
}

func TestShouldRedactNestedSealer(t *testing.T) {
	t.Parallel()
	sealer, keyWord := markedSealer(t)

	logs := testlogs.LogNested(t, *sealer)

	testlogs.WantNestedRedacted(t, logs, []string{keyWord})
}

func TestShouldHidePrivateSealKey(t *testing.T) {
	t.Parallel()
	sealer, keyWord := markedSealer(t)

	printed := testlogs.PrintPrivate(*sealer)

	testlogs.WantNoSecrets(t, printed, nil, keyWord)
}
