package testlogs

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func WantNoSecrets(t *testing.T, logs []byte, err error, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if bytes.Contains(logs, []byte(secret)) {
			t.Fatal("secret leaked in logs")
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Fatal("secret leaked in error")
		}
	}
}

func WantNoKeySecrets(t *testing.T, logs []byte, err error, keys ...[]byte) {
	t.Helper()
	for _, key := range keys {
		if len(key) == 0 {
			continue
		}
		WantNoSecrets(
			t,
			logs,
			err,
			string(key),
			fmt.Sprintf("%d", key),
			hex.EncodeToString(key),
			base64.StdEncoding.EncodeToString(key),
			base64.RawURLEncoding.EncodeToString(key),
		)
	}
}
