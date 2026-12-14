package opaquetokentests

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"
)

const (
	wantSealKeyBytes = 32
	wantNonceBytes   = 12
	wantTagBytes     = 16
)

func sealKey(t *testing.T, size int) []byte {
	t.Helper()
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func newSealer(t *testing.T, keys ...[]byte) *opaquetoken.Sealer {
	t.Helper()
	sealer, err := opaquetoken.NewSealer(keys)
	if err != nil {
		t.Fatal(err)
	}
	return sealer
}

func newRandomSealer(t *testing.T) *opaquetoken.Sealer {
	t.Helper()
	return newSealer(t, sealKey(t, wantSealKeyBytes))
}

func wantFreshNonces(t *testing.T, token string, first, second []byte) {
	t.Helper()
	want := wantNonceBytes + len(token) + wantTagBytes
	for _, sealed := range [][]byte{first, second} {
		if len(sealed) != want {
			t.Fatalf("sealed length = %d, want %d", len(sealed), want)
		}
	}
	if bytes.Equal(first, second) || bytes.Equal(first[:wantNonceBytes], second[:wantNonceBytes]) {
		t.Error("reused sealed value or nonce")
	}
}

func wantOpenedToken(t *testing.T, opened string, err error, token string) {
	t.Helper()
	if err != nil || opened != token {
		t.Errorf("token did not round trip: %v", err)
	}
}

func wantInvalidSeal(t *testing.T, opened string, err error) {
	t.Helper()
	if opened != "" || !errors.Is(err, opaquetoken.ErrSealInvalid) {
		t.Errorf("expected empty token and ErrSealInvalid, got error %v", err)
	}
}

type rotationFixture struct {
	oldReader, newReader, rotated *opaquetoken.Sealer
	token                         string
	oldToken, freshToken          []byte
}

func newRotationFixture(t *testing.T) rotationFixture {
	t.Helper()
	oldKey, newKey := sealKey(t, wantSealKeyBytes), sealKey(t, wantSealKeyBytes)
	oldReader, newReader := newSealer(t, oldKey), newSealer(t, newKey)
	token := opaquetoken.New()
	oldToken := oldReader.Seal(token, mocks.Binding)
	keys := [][]byte{newKey, oldKey}
	rotated := newSealer(t, keys...)
	clear(oldKey)
	clear(newKey)
	clear(keys)

	freshToken := rotated.Seal(token, mocks.Binding)

	return rotationFixture{oldReader, newReader, rotated, token, oldToken, freshToken}
}

type invalidSealCase struct {
	name    string
	reader  *opaquetoken.Sealer
	value   []byte
	binding string
}

func invalidSeals(t *testing.T) []invalidSealCase {
	t.Helper()
	sealer := newRandomSealer(t)
	sealed := sealer.Seal(opaquetoken.New(), mocks.Binding)
	changed := bytes.Clone(sealed)
	changed[wantNonceBytes] ^= 1
	return []invalidSealCase{
		{"should reject a different recipient", sealer, sealed, mocks.OtherRecipient},
		{"should reject a different kind", sealer, sealed, mocks.OtherKind},
		{"should reject changed ciphertext", sealer, changed, mocks.Binding},
		{"should reject an unrelated key", newRandomSealer(t), sealed, mocks.Binding},
		{"should reject nil input", sealer, nil, mocks.Binding},
		{"should reject a truncated tag", sealer, sealed[:wantNonceBytes+wantTagBytes-1], mocks.Binding},
	}
}

func wantPrivateLog(t *testing.T, output []byte, message string, keys [][]byte) {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal(output, &record); err != nil {
		t.Fatal(err)
	}
	if record[slog.MessageKey] != message || record[slog.TimeKey] == nil || record[slog.LevelKey] == nil {
		t.Error("missing standard log fields")
	}
	delete(record, slog.MessageKey)
	delete(record, slog.TimeKey)
	delete(record, slog.LevelKey)
	if len(record) != 0 {
		t.Error("unexpected sealer attributes")
	}
	for _, key := range keys {
		for _, encoded := range []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key)} {
			if bytes.Contains(output, []byte(encoded)) {
				t.Error("log contains seal key")
			}
		}
	}
}
