package opaquetokentests

import (
	"bytes"
	"log/slog"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"
)

func TestShouldRejectInvalidSealKeys(t *testing.T) {
	t.Parallel()
	const (
		empty = "opaquetoken: seal key list is empty"
		size  = "opaquetoken: seal key requires exactly 32 bytes"
	)

	t.Run("should declare the seal key size", func(t *testing.T) {
		t.Parallel()
		const expected = wantSealKeyBytes

		keySize := opaquetoken.SealKeyBytes

		if keySize != expected {
			t.Fatalf("seal key size = %d, want %d", keySize, expected)
		}
	})
	for _, tc := range []struct {
		name string
		keys [][]byte
		want string
	}{
		{"should reject a nil list", nil, empty},
		{"should reject an empty list", [][]byte{}, empty},
		{"should reject a short key", [][]byte{sealKey(t, wantSealKeyBytes-1)}, size},
		{"should reject a long fallback key", [][]byte{sealKey(t, wantSealKeyBytes), sealKey(t, wantSealKeyBytes+1)}, size},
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
	sealer := newRandomSealer(t)
	token := opaquetoken.New()

	first := sealer.Seal(token, mocks.Binding)
	second := sealer.Seal(token, mocks.Binding)

	wantFreshNonces(t, token, first, second)
	for name, sealed := range map[string][]byte{"first": first, "second": second} {
		t.Run("should open the "+name+" sealed token", func(t *testing.T) {
			t.Parallel()

			opened, err := sealer.Open(sealed, mocks.Binding)

			wantOpenedToken(t, opened, err, token)
		})
	}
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
	t.Run("should reject the fresh token with the old key", func(t *testing.T) {
		t.Parallel()
		reader := fixture.oldReader

		opened, err := reader.Open(fixture.freshToken, mocks.Binding)

		wantInvalidSeal(t, opened, err)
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
	for _, tc := range invalidSeals(t) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opened, err := tc.reader.Open(tc.value, tc.binding)

			wantInvalidSeal(t, opened, err)
		})
	}
}

func TestShouldPanicOnUninitializedSealer(t *testing.T) {
	t.Parallel()
	const expected = "opaquetoken: uninitialized sealer"
	token := opaquetoken.New()
	for name, sealer := range map[string]*opaquetoken.Sealer{"nil": nil, "zero": {}} {
		t.Run("should panic when sealing with a "+name+" sealer", func(t *testing.T) {
			t.Parallel()

			value := capturePanic(func() { sealer.Seal(token, mocks.Binding) })

			wantPanic(t, value, expected)
		})
		t.Run("should panic when opening with a "+name+" sealer", func(t *testing.T) {
			t.Parallel()

			value := capturePanic(func() { sealer.Open(nil, mocks.Binding) })

			wantPanic(t, value, expected)
		})
	}
}

func TestShouldOmitSealKeysFromLogs(t *testing.T) {
	t.Parallel()
	const message = "sealed token"
	keys := [][]byte{sealKey(t, wantSealKeyBytes), sealKey(t, wantSealKeyBytes)}
	sealer := newSealer(t, keys...)
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	logger.Info(message, "sealer", sealer)

	wantPrivateLog(t, output.Bytes(), message, keys)
}
