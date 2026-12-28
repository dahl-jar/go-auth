package opaquetoken

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
)

const MinKeyBytes = 32

type Hasher struct {
	key func() []byte
}

var _ slog.LogValuer = (*Hasher)(nil)

func NewHasher(key []byte) (*Hasher, error) {
	if len(key) < MinKeyBytes {
		return nil, fmt.Errorf("opaquetoken: key requires %d bytes or more", MinKeyBytes)
	}
	ownKey := bytes.Clone(key)
	return &Hasher{key: func() []byte { return ownKey }}, nil
}

func (hasher *Hasher) Digest(token string) string {
	hasher.checkInitialized()
	authenticator := hmac.New(sha256.New, hasher.key())
	authenticator.Write([]byte(token))
	return hex.EncodeToString(authenticator.Sum(nil))
}

func (hasher *Hasher) Derive(purpose, token string) string {
	hasher.checkInitialized()
	derived, err := hkdf.Key(sha256.New, hasher.key(), nil, purpose+"\n"+token, tokenBytes)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(derived)
}

func (hasher *Hasher) checkInitialized() {
	if hasher == nil || hasher.key == nil {
		panic("opaquetoken: uninitialized hasher")
	}
}

func (hasher *Hasher) LogValue() slog.Value {
	return slog.GroupValue()
}

var _ fmt.Formatter = Hasher{}

func (hasher Hasher) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "[redacted]")
}
