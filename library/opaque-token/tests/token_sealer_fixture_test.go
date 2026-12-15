package opaquetokentests

import (
	"bytes"
	"errors"
	"log/slog"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/opaque-token/tests/mocks"
)

const (
	wantSealKeyBytes = 32
	wantNonceBytes   = 12
	wantTagBytes     = 16
)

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
	newReader, rotated   *opaquetoken.Sealer
	token                string
	oldToken, freshToken []byte
}

func newRotationFixture(t *testing.T) rotationFixture {
	t.Helper()
	oldKey, newKey := testsetup.RandomKey(t, wantSealKeyBytes), testsetup.RandomKey(t, wantSealKeyBytes)
	oldReader, newReader := testsetup.NewTokenSealer(t, oldKey), testsetup.NewTokenSealer(t, newKey)
	token := opaquetoken.New()
	oldToken := oldReader.Seal(token, mocks.Binding)
	keys := [][]byte{newKey, oldKey}
	rotated := testsetup.NewTokenSealer(t, keys...)
	clear(oldKey)
	clear(newKey)
	clear(keys)

	freshToken := rotated.Seal(token, mocks.Binding)

	return rotationFixture{newReader, rotated, token, oldToken, freshToken}
}

func wantPrivateLog(t *testing.T, output []byte, message string, keys [][]byte) {
	t.Helper()
	testlogs.WantLines(t, output, testlogs.InOrder, testlogs.Line{
		slog.LevelKey:   slog.LevelInfo.String(),
		slog.MessageKey: message,
	})
	testlogs.WantNoKeySecrets(t, output, nil, keys...)
}
