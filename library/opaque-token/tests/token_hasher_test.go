package opaquetokentests

import (
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"sync"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"
)

func TestShouldEnforceMinimumKeyLength(t *testing.T) {
	t.Parallel()
	t.Run("should reject a short key", func(t *testing.T) {
		t.Parallel()
		const shortKey = "opaquetoken: key requires 32 bytes or more"

		hasher, err := opaquetoken.NewHasher(mocks.HashKey(mocks.MinimumKeyBytes - 1))

		if hasher != nil || err == nil || err.Error() != shortKey {
			t.Errorf("expected nil hasher and %q, got error %v", shortKey, err)
		}
	})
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
	t.Run("should preserve a trailing space", func(t *testing.T) {
		t.Parallel()
		hasher := newHasher(t, mocks.HashKey(mocks.KeySize))

		digest := hasher.Digest(mocks.Message + " ")

		wantDigest(t, digest, mocks.SpacedDigest)
	})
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

const derivationPurpose = "test purpose"

func TestShouldSeparateDerivedTokensFromDigests(t *testing.T) {
	t.Parallel()
	hasher := newHasher(t, mocks.HashKey(mocks.KeySize))
	digest, err := hex.DecodeString(hasher.Digest(derivationPurpose + "\n" + mocks.Message))
	if err != nil {
		t.Fatal(err)
	}

	derived := hasher.Derive(derivationPurpose, mocks.Message)

	if derived != mocks.DerivedToken() || derived == base64.RawURLEncoding.EncodeToString(digest) {
		t.Error("derived token changed or matched the digest")
	}
}

func TestShouldPanicOnUninitializedHasher(t *testing.T) {
	t.Parallel()
	for name, hasher := range map[string]*opaquetoken.Hasher{"should panic on a nil hasher": nil, "should panic on a zero hasher": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			value := capturePanic(func() { hasher.Digest(mocks.Message) })
			derived := capturePanic(func() { hasher.Derive(derivationPurpose, mocks.Message) })

			wantPanic(t, derived, "opaquetoken: uninitialized hasher")
			wantPanic(t, value, "opaquetoken: uninitialized hasher")
		})
	}
}

const markedKey = "hasher-marker-01234567890123456789"

func TestShouldRedactNestedHasher(t *testing.T) {
	t.Parallel()
	key := []byte(markedKey)
	hasher := newHasher(t, key)

	logs := testlogs.LogNested(t, *hasher)

	testlogs.WantNestedRedacted(t, logs, nil, key)
}

func TestShouldHidePrivateHasherKey(t *testing.T) {
	t.Parallel()
	key := []byte(markedKey)
	hasher := newHasher(t, key)

	printed := testlogs.PrintPrivate(*hasher)

	testlogs.WantNoKeySecrets(t, printed, nil, key)
}
