package opaquetokentests

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

const (
	wantMinKeyBytes = 32
	keySize         = 131
	keyByte         = 0xaa
	message         = "Test Using Larger Than Block-Size Key - Hash Key First"
	wantDigest      = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
	minDigest       = "e0c56032d9053afe4787b467b28418c8207a241652c851d9f590fc486e42fc80"
)

func hasher(t *testing.T, key []byte) *opaquetoken.Hasher {
	t.Helper()
	h, err := opaquetoken.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestShouldEnforceMinimumKeyLength(t *testing.T) {
	t.Parallel()

	const shortKey = "opaquetoken: key requires 32 bytes or more"
	if opaquetoken.MinKeyBytes != wantMinKeyBytes {
		t.Fatalf("minimum key length = %d, want %d", opaquetoken.MinKeyBytes, wantMinKeyBytes)
	}
	for _, tc := range []struct {
		name    string
		key     []byte
		wantErr string
	}{
		{"should reject a nil key", nil, shortKey},
		{"should reject an empty key", []byte{}, shortKey},
		{"should reject a short key", bytes.Repeat([]byte{keyByte}, wantMinKeyBytes-1), shortKey},
		{"should hash with a minimum length key", bytes.Repeat([]byte{keyByte}, wantMinKeyBytes), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, err := opaquetoken.NewHasher(tc.key)
			if tc.wantErr != "" {
				if h != nil || err == nil || err.Error() != tc.wantErr {
					t.Errorf("expected nil hasher and %q, got error %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if h == nil || h.Digest(message) != minDigest {
				t.Error("wrong digest at minimum key length")
			}
		})
	}
}

func TestShouldCopyTheKey(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{keyByte}, wantMinKeyBytes)
	h := hasher(t, key)
	before := h.Digest(message)
	clear(key)
	if h.Digest(message) != before {
		t.Error("clearing caller key changed digest")
	}
}

func TestShouldMatchTheTokenDigest(t *testing.T) {
	t.Parallel()

	const spacedDigest = "398469a6140101269e9baf4b80a944396f76e7ff59b547885d33fe1450d1f1f5"
	for _, tc := range []struct {
		name, token, want string
	}{
		{"should match RFC 4231 case 6", message, wantDigest},
		{"should preserve a trailing space", message + " ", spacedDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := hasher(t, bytes.Repeat([]byte{keyByte}, keySize))
			if h.Digest(tc.token) != tc.want {
				t.Error("digest differs from reference")
			}
		})
	}
}

func TestShouldShareHasherAcrossGoroutines(t *testing.T) {
	t.Parallel()

	const workers = 8
	h := hasher(t, bytes.Repeat([]byte{keyByte}, keySize))
	var group sync.WaitGroup
	t.Cleanup(group.Wait)
	for range workers {
		group.Go(func() {
			if h.Digest(message) != wantDigest {
				t.Error("shared hasher returned wrong digest")
			}
		})
	}
	group.Wait()
}

func TestShouldOmitTheKeyFromLogs(t *testing.T) {
	t.Parallel()

	h := hasher(t, bytes.Repeat([]byte{keyByte}, wantMinKeyBytes))
	value := slog.AnyValue(h).Resolve()
	if value.Kind() != slog.KindGroup || len(value.Group()) != 0 {
		t.Error("expected empty log group")
	}
}

func TestShouldPanicOnUninitializedHasher(t *testing.T) {
	t.Parallel()

	const wantPanic = "opaquetoken: uninitialized hasher"
	for name, h := range map[string]*opaquetoken.Hasher{"should panic on a nil hasher": nil, "should panic on a zero hasher": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() != wantPanic {
					t.Error("expected uninitialized hasher panic")
				}
			}()
			h.Digest(message)
		})
	}
}
