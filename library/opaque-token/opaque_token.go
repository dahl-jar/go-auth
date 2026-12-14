package opaquetoken

import (
	"crypto/rand"
	"encoding/base64"
)

const tokenBytes = 32

func New() string {
	var randomBytes [tokenBytes]byte
	readRandomCannotFail(randomBytes[:])
	return base64.RawURLEncoding.EncodeToString(randomBytes[:])
}

func readRandomCannotFail(randomBytes []byte) {
	if _, err := rand.Read(randomBytes); err != nil {
		panic(err)
	}
}
