package opaquetokentests

import (
	"encoding/base64"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

func wantCanonicalToken(t *testing.T, token string) {
	t.Helper()
	const wantBytes = 32
	encoding := base64.RawURLEncoding.Strict()
	decoded, err := encoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != wantBytes || encoding.EncodeToString(decoded) != token {
		t.Errorf("expected canonical raw URL encoding of %d bytes", wantBytes)
	}
}

func newHasher(t *testing.T, key []byte) *opaquetoken.Hasher {
	t.Helper()
	hasher, err := opaquetoken.NewHasher(key)
	if err != nil {
		t.Fatal(err)
	}
	return hasher
}

func capturePanic(operation func()) (value any) {
	defer func() { value = recover() }()
	operation()
	return nil
}

func wantPanic(t *testing.T, value any, expected string) {
	t.Helper()
	if value != expected {
		t.Errorf("panic = %v, want %q", value, expected)
	}
}

func wantDigest(t *testing.T, digest, expected string) {
	t.Helper()
	if digest != expected {
		t.Error("digest differs from reference")
	}
}
