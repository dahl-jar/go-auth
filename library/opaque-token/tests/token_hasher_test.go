package opaquetokentests

import (
	"log/slog"
	"sync"
	"testing"

	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func TestShouldEnforceMinimumKeyLength(t *testing.T) {
	t.Parallel()
	t.Run("should declare the minimum key length", func(t *testing.T) {
		t.Parallel()
		const expected = mocks.MinimumKeyBytes

		minimum := opaquetoken.MinKeyBytes

		if minimum != expected {
			t.Fatalf("minimum key length = %d, want %d", minimum, expected)
		}
	})
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"should reject a nil key", nil},
		{"should reject an empty key", []byte{}},
		{"should reject a short key", mocks.HashKey(mocks.MinimumKeyBytes - 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const shortKey = "opaquetoken: key requires 32 bytes or more"

			hasher, err := opaquetoken.NewHasher(tc.key)

			if hasher != nil || err == nil || err.Error() != shortKey {
				t.Errorf("expected nil hasher and %q, got error %v", shortKey, err)
			}
		})
	}
	t.Run("should hash with a minimum length key", func(t *testing.T) {
		t.Parallel()
		hasher := newHasher(t, mocks.HashKey(mocks.MinimumKeyBytes))
		if hasher == nil {
			t.Fatal("nil hasher at minimum key length")
		}

		digest := hasher.Digest(mocks.Message)

		wantDigest(t, digest, mocks.MinimumKeyDigest)
	})
}

func TestShouldCopyTheKey(t *testing.T) {
	t.Parallel()
	key := mocks.HashKey(mocks.MinimumKeyBytes)
	hasher := newHasher(t, key)
	originalDigest := hasher.Digest(mocks.Message)
	clear(key)

	digest := hasher.Digest(mocks.Message)

	wantDigest(t, digest, originalDigest)
}

func TestShouldMatchTheTokenDigest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, token, expected string }{
		{"should match RFC 4231 case 6", mocks.Message, mocks.Digest},
		{"should preserve a trailing space", mocks.Message + " ", mocks.SpacedDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hasher := newHasher(t, mocks.HashKey(mocks.KeySize))

			digest := hasher.Digest(tc.token)

			wantDigest(t, digest, tc.expected)
		})
	}
}

func TestShouldShareHasherAcrossGoroutines(t *testing.T) {
	t.Parallel()
	const workers = 8
	hasher := newHasher(t, mocks.HashKey(mocks.KeySize))
	var digests [workers]string
	var group sync.WaitGroup
	t.Cleanup(group.Wait)

	for i := range workers {
		group.Go(func() { digests[i] = hasher.Digest(mocks.Message) })
	}
	group.Wait()

	for _, digest := range digests {
		wantDigest(t, digest, mocks.Digest)
	}
}

func TestShouldOmitTheKeyFromLogs(t *testing.T) {
	t.Parallel()
	hasher := newHasher(t, mocks.HashKey(mocks.MinimumKeyBytes))

	value := slog.AnyValue(hasher).Resolve()

	if value.Kind() != slog.KindGroup || len(value.Group()) != 0 {
		t.Error("expected empty log group")
	}
}

func TestShouldPanicOnUninitializedHasher(t *testing.T) {
	t.Parallel()
	for name, hasher := range map[string]*opaquetoken.Hasher{"should panic on a nil hasher": nil, "should panic on a zero hasher": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			value := capturePanic(func() { hasher.Digest(mocks.Message) })

			wantPanic(t, value, "opaquetoken: uninitialized hasher")
		})
	}
}
