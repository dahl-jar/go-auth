package settingstests

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

func environment() map[string]string {
	key := make([]byte, 32)
	rand.Read(key)
	return map[string]string{
		"MAIL_PROVIDER": "log", "MAIL_FROM": "sender@example.test", "APP_NAME": "Books", "APP_BASE_URL": "http://localhost:8080",
		"TOKEN_SEAL_KEY": base64.StdEncoding.EncodeToString(key),
		"DB_HOST":        "localhost", "DB_NAME": "auth", "DB_USERNAME": "user", "DB_PASSWORD": rand.Text(),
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
		{"should reject insecure delivery and short seal key", map[string]string{"MAIL_PROVIDER": "resend", "RESEND_API_KEY": rand.Text(), "TOKEN_SEAL_KEY": "YQ=="}, "APP_BASE_URL must be a canonical site origin using HTTPS for resend; TOKEN_SEAL_KEY must encode 32 bytes in base64"},
		{"should reject unsafe mail settings", map[string]string{"MAIL_PROVIDER": "resend", "RESEND_API_KEY": "a b", "MAIL_FROM": "Books <sender@example.test>", "APP_NAME": "a\nb", "APP_BASE_URL": "https://Books.test"}, "RESEND_API_KEY must contain printable non-space ASCII; MAIL_FROM must be a single bare address; APP_NAME must be single-line text; APP_BASE_URL must be a canonical site origin using HTTPS for resend"},
		{"should reject a bcrypt minimum above 72", map[string]string{"PASSWORD_HASH": "bcrypt", "PASSWORD_MIN_LENGTH": "73"}, "PASSWORD_MIN_LENGTH must not exceed 72 for bcrypt"},
		{"should accept an Argon2id minimum of 128", map[string]string{"PASSWORD_HASH": "argon2id", "PASSWORD_MIN_LENGTH": "128"}, ""},
		{"should reject unsafe account limits", map[string]string{"PASSWORD_MIN_LENGTH": "7", "DELETION_GRACE_PERIOD": "721h"}, "PASSWORD_MIN_LENGTH must be an integer from 8 to 128; DELETION_GRACE_PERIOD must be a duration from 1s to 720h"},
		{"should reject blank options", map[string]string{"DB_PORT": " ", "SESSION_LIFETIME": "", "PASSWORD_HASH": "", "LISTEN_ADDRESS": ""}, "DB_PORT must not be empty; SESSION_LIFETIME must not be empty; PASSWORD_HASH must not be empty; LISTEN_ADDRESS must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := environment()
			maps.Copy(values, tc.changes)

			config, err := read(values)

			if tc.problems == "" {
				if err != nil || config.PasswordMinLength != 128 {
					t.Fatalf("password minimum = %d, error = %v, want 128", config.PasswordMinLength, err)
				}
				return
			}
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

func TestShouldApplyAccountDefaults(t *testing.T) {
	values := environment()
	values["RESEND_API_KEY"] = "ignored"

	config, err := read(values)
	if err != nil {
		t.Fatal(err)
	}

	if config.PasswordMinLength != 0 || config.DeletionGracePeriod != 720*time.Hour || len(config.ResendAPIKey) != 0 || base64.StdEncoding.EncodeToString(config.TokenSealKey) != values["TOKEN_SEAL_KEY"] {
		t.Fatal("unexpected account defaults or seal key")
	}
}
