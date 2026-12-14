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
	ciphers []cipher.AEAD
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
	return &Sealer{ciphers: ciphers}, nil
}

func (sealer *Sealer) checkInitialized() {
	if sealer == nil || len(sealer.ciphers) == 0 {
		panic("opaquetoken: uninitialized sealer")
	}
}

func (sealer *Sealer) Seal(token, binding string) []byte {
	sealer.checkInitialized()
	return sealer.ciphers[0].Seal(nil, nil, []byte(token), []byte(binding))
}

func (sealer *Sealer) Open(sealed []byte, binding string) (string, error) {
	sealer.checkInitialized()
	for _, tokenCipher := range sealer.ciphers {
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
