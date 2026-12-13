package opaquetoken

import (
	"crypto/rand"
	"encoding/base64"
)

const tokenBytes = 32

func New() string {
	var raw [tokenBytes]byte
	readRandomCannotFail(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func readRandomCannotFail(raw []byte) {
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
}
