package settingstests

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

func environment() map[string]string {
	return map[string]string{
		"DB_HOST": "localhost", "DB_NAME": "auth", "DB_USERNAME": "user", "DB_PASSWORD": rand.Text(),
		"JWT_SECRET": rand.Text() + rand.Text(), "TOKEN_HASH_KEY": rand.Text() + rand.Text(),
		"JWT_ISSUER": "issuer", "JWT_AUDIENCE": "audience", "FRONTEND_ORIGINS": "https://example.test",
	}
}

func read(values map[string]string) (settings.Config, error) {
	return settings.Read(func(name string) (string, bool) { value, present := values[name]; return value, present })
}

func TestShouldListAllInvalidSettings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		changes  map[string]string
		problems string
	}{
		{"should list conflicting and invalid settings", map[string]string{"DB_PASSWORD_FILE": "unused", "DB_PORT": "bad", "JWT_ISSUER": ""}, "set only one of DB_PASSWORD and DB_PASSWORD_FILE; DB_PORT must be an integer from 1 to 65535; JWT_ISSUER is required"},
		{"should reject access tokens that outlast idle sessions", map[string]string{"ACCESS_TOKEN_LIFETIME": "2h", "SESSION_IDLE_LIMIT": "1h"}, "ACCESS_TOKEN_LIFETIME must be shorter than SESSION_IDLE_LIMIT"},
		{"should report invalid network settings", map[string]string{
			"FRONTEND_ORIGINS": "https://example.test/path", "TRUSTED_PROXIES": "192.0.2.1",
			"ROUTE_PREFIX": "/auth/", "VISITOR_ADDRESS_HEADER": "Visitor IP",
		}, "FRONTEND_ORIGINS must be a comma-separated list of HTTP or HTTPS origins; " +
			"ROUTE_PREFIX must be an absolute path without a trailing slash; " +
			"TRUSTED_PROXIES must be a comma-separated list of CIDR ranges; VISITOR_ADDRESS_HEADER must be an HTTP header name"},
		{"should reject an origin with its default port", map[string]string{"FRONTEND_ORIGINS": "https://example.test:443"}, "FRONTEND_ORIGINS must use lowercase hosts without a default port"},
		{"should reject an origin with uppercase letters", map[string]string{"FRONTEND_ORIGINS": "https://Example.test"}, "FRONTEND_ORIGINS must use lowercase hosts without a default port"},
		{"should reject shared metrics and login address", map[string]string{"METRICS_ADDRESS": ":8080"}, "METRICS_ADDRESS must differ from LISTEN_ADDRESS"},
		{"should reject blank options", map[string]string{"DB_PORT": " ", "SESSION_LIFETIME": "", "PASSWORD_HASH": "", "LISTEN_ADDRESS": ""}, "DB_PORT must not be empty; SESSION_LIFETIME must not be empty; PASSWORD_HASH must not be empty; LISTEN_ADDRESS must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := environment()
			maps.Copy(values, tc.changes)

			_, err := read(values)

			if err == nil || err.Error() != "invalid settings: "+tc.problems {
				t.Fatalf("settings error = %v, want %s", err, tc.problems)
			}
		})
	}
}

func TestShouldKeepSpacesInFileSecrets(t *testing.T) {
	values := environment()
	password := values["DB_PASSWORD"] + " "
	delete(values, "DB_PASSWORD")
	values["DB_PASSWORD_FILE"] = filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(values["DB_PASSWORD_FILE"], []byte(password+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := read(values)
	if err != nil {
		t.Fatal(err)
	}

	if config.DBPassword != password {
		t.Fatal("password changed after removing CRLF")
	}
}

func TestShouldHideSettingsSecrets(t *testing.T) {
	config, err := read(environment())
	if err != nil {
		t.Fatal(err)
	}

	formatted := fmt.Sprintf("%+v", config)
	logged := slog.AnyValue(config).Resolve()

	if formatted != "[redacted]" || !logged.Equal(slog.StringValue("[redacted]")) {
		t.Fatal("settings exposed in formatted output or logs")
	}
}
