package opaquetoken

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"log/slog"
)

const SealKeyBytes = 32

var ErrSealInvalid = errors.New("opaquetoken: sealed token invalid")

type Sealer struct {
	ciphers func() []cipher.AEAD
}

var _ slog.LogValuer = (*Sealer)(nil)

func NewSealer(keys [][]byte) (*Sealer, error) {
	if len(keys) == 0 {
		return nil, errors.New("opaquetoken: seal key list is empty")
	}
	ciphers := make([]cipher.AEAD, len(keys))
	for i, key := range keys {
		if len(key) != SealKeyBytes {
			return nil, fmt.Errorf("opaquetoken: seal key requires exactly %d bytes", SealKeyBytes)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		ciphers[i], err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
	}
	return &Sealer{ciphers: func() []cipher.AEAD { return ciphers }}, nil
}

func (sealer *Sealer) checkInitialized() {
	if sealer == nil || sealer.ciphers == nil {
		panic("opaquetoken: uninitialized sealer")
	}
}

func (sealer *Sealer) Seal(token, binding string) []byte {
	sealer.checkInitialized()
	return sealer.ciphers()[0].Seal(nil, nil, []byte(token), []byte(binding))
}

func (sealer *Sealer) Open(sealed []byte, binding string) (string, error) {
	sealer.checkInitialized()
	for _, tokenCipher := range sealer.ciphers() {
		token, err := tokenCipher.Open(nil, nil, sealed, []byte(binding))
		if err == nil {
			return string(token), nil
		}
	}
	return "", ErrSealInvalid
}

func (sealer *Sealer) LogValue() slog.Value {
	return slog.GroupValue()
}

var _ fmt.Formatter = Sealer{}

func (sealer Sealer) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "[redacted]")
}
