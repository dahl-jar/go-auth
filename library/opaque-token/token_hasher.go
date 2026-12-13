package opaquetoken

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
)

const MinKeyBytes = 32

type Hasher struct {
	key []byte
}

var _ slog.LogValuer = (*Hasher)(nil)

func NewHasher(key []byte) (*Hasher, error) {
	if len(key) < MinKeyBytes {
		return nil, fmt.Errorf("opaquetoken: key requires %d bytes or more", MinKeyBytes)
	}
	return &Hasher{key: bytes.Clone(key)}, nil
}

func (h *Hasher) Digest(token string) string {
	if h == nil || len(h.key) == 0 {
		panic("opaquetoken: uninitialized hasher")
	}
	mac := hmac.New(sha256.New, h.key)
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *Hasher) LogValue() slog.Value {
	return slog.GroupValue()
}
