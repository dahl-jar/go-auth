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
)

const (
	wantSealKeyBytes = 32
	binding          = "email_verification\nuser@example.com"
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

func sealer(t *testing.T, keys ...[]byte) *opaquetoken.Sealer {
	t.Helper()
	s, err := opaquetoken.NewSealer(keys)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestShouldRejectInvalidSealKeys(t *testing.T) {
	t.Parallel()
	const (
		empty = "opaquetoken: seal key list is empty"
		size  = "opaquetoken: seal key requires exactly 32 bytes"
	)
	if opaquetoken.SealKeyBytes != wantSealKeyBytes {
		t.Fatalf("seal key size = %d, want %d", opaquetoken.SealKeyBytes, wantSealKeyBytes)
	}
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
			s, err := opaquetoken.NewSealer(tc.keys)
			if s != nil || err == nil || err.Error() != tc.want {
				t.Errorf("expected nil sealer and %q, got error %v", tc.want, err)
			}
		})
	}
}

func TestShouldSealWithFreshNonces(t *testing.T) {
	t.Parallel()
	s := sealer(t, sealKey(t, wantSealKeyBytes))
	token := opaquetoken.New()
	first, second := s.Seal(token, binding), s.Seal(token, binding)
	want := wantNonceBytes + len(token) + wantTagBytes
	for _, sealed := range [][]byte{first, second} {
		if len(sealed) != want {
			t.Fatalf("sealed length = %d, want %d", len(sealed), want)
		}
		got, err := s.Open(sealed, binding)
		if err != nil || got != token {
			t.Errorf("token did not round trip: %v", err)
		}
	}
	if bytes.Equal(first, second) || bytes.Equal(first[:wantNonceBytes], second[:wantNonceBytes]) {
		t.Error("reused sealed value or nonce")
	}
}

func TestShouldOpenTokensAcrossKeyRotation(t *testing.T) {
	t.Parallel()
	oldKey, newKey := sealKey(t, wantSealKeyBytes), sealKey(t, wantSealKeyBytes)
	oldReader, newReader := sealer(t, oldKey), sealer(t, newKey)
	token := opaquetoken.New()
	old := oldReader.Seal(token, binding)
	keys := [][]byte{newKey, oldKey}
	rotated := sealer(t, keys...)
	clear(oldKey)
	clear(newKey)
	clear(keys)

	fresh := rotated.Seal(token, binding)
	if got, err := rotated.Open(old, binding); err != nil || got != token {
		t.Errorf("could not read old token: %v", err)
	}
	if got, err := newReader.Open(fresh, binding); err != nil || got != token {
		t.Errorf("could not read new token: %v", err)
	}
	if got, err := oldReader.Open(fresh, binding); got != "" || !errors.Is(err, opaquetoken.ErrSealInvalid) {
		t.Errorf("expected rejection by old key, got %v", err)
	}
}

func TestShouldRejectInvalidSealedTokens(t *testing.T) {
	t.Parallel()
	const want = "opaquetoken: sealed token invalid"
	if opaquetoken.ErrSealInvalid.Error() != want {
		t.Fatalf("invalid token error = %q, want %q", opaquetoken.ErrSealInvalid, want)
	}
	s := sealer(t, sealKey(t, wantSealKeyBytes))
	sealed := s.Seal(opaquetoken.New(), binding)
	changed := bytes.Clone(sealed)
	changed[wantNonceBytes] ^= 1
	for _, tc := range []struct {
		name    string
		reader  *opaquetoken.Sealer
		value   []byte
		binding string
	}{
		{"should reject a different recipient", s, sealed, "email_verification\nother@example.com"},
		{"should reject a different kind", s, sealed, "other\nuser@example.com"},
		{"should reject changed ciphertext", s, changed, binding},
		{"should reject an unrelated key", sealer(t, sealKey(t, wantSealKeyBytes)), sealed, binding},
		{"should reject nil input", s, nil, binding},
		{"should reject a truncated tag", s, sealed[:wantNonceBytes+wantTagBytes-1], binding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.reader.Open(tc.value, tc.binding)
			if got != "" || !errors.Is(err, opaquetoken.ErrSealInvalid) {
				t.Errorf("expected empty token and ErrSealInvalid, got error %v", err)
			}
		})
	}
}

func TestShouldPanicOnUninitializedSealer(t *testing.T) {
	t.Parallel()
	const wantPanic = "opaquetoken: uninitialized sealer"
	token := opaquetoken.New()
	for name, s := range map[string]*opaquetoken.Sealer{"nil": nil, "zero": {}} {
		for operation, call := range map[string]func(){
			"sealing": func() { s.Seal(token, binding) },
			"opening": func() { s.Open(nil, binding) },
		} {
			t.Run("should panic when "+operation+" with a "+name+" sealer", func(t *testing.T) {
				t.Parallel()
				defer func() {
					if recover() != wantPanic {
						t.Error("expected uninitialized sealer panic")
					}
				}()
				call()
			})
		}
	}
}

func TestShouldOmitSealKeysFromLogs(t *testing.T) {
	t.Parallel()
	const msg = "sealed token"
	keys := [][]byte{sealKey(t, wantSealKeyBytes), sealKey(t, wantSealKeyBytes)}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info(msg, "sealer", sealer(t, keys...))

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record[slog.MessageKey] != msg || record[slog.TimeKey] == nil || record[slog.LevelKey] == nil {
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
			if bytes.Contains(buf.Bytes(), []byte(encoded)) {
				t.Error("log contains seal key")
			}
		}
	}
}
