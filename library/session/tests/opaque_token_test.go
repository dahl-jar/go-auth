package sessiontests

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func digest(key []byte, token string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestShouldIssueOpaqueRefreshTokens(t *testing.T) {
	const encoded = 43
	const decoded = 32
	f := verified(t)
	a, b := f.login(t, ordinary), f.login(t, ordinary)
	if a.RefreshToken == b.RefreshToken {
		t.Error("repeated refresh token")
	}
	for _, token := range []string{a.RefreshToken, b.RefreshToken} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
		check(t, err)
		if len(raw) != decoded || len(token) != encoded {
			t.Error("wrong refresh token length")
		}
	}
}
