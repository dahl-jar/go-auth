package settings

import (
	"bytes"
	"encoding/base64"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

const (
	bcryptLimit                = 72
	sealBytes                  = opaquetoken.SealKeyBytes
	minimumPassword            = 8
	maximumPassword            = 128
	DefaultDeletionGracePeriod = 720 * time.Hour
)

func (reader *reader) accounts(config *Config) {
	reader.mail(config)
	reader.site(config)
	config.TokenSealKey = reader.sealKey()
	if value, present := reader.lookup("PASSWORD_MIN_LENGTH"); present {
		config.PasswordMinLength = decimal(strings.TrimSpace(value), maximumPassword)
		if config.PasswordMinLength < minimumPassword {
			reader.problem("PASSWORD_MIN_LENGTH must be an integer from 8 to 128")
		}
	}
	config.DeletionGracePeriod = reader.lifetime("DELETION_GRACE_PERIOD", DefaultDeletionGracePeriod)
}

func (reader *reader) mail(config *Config) {
	config.MailProvider = reader.choice("MAIL_PROVIDER", "", Resend, Log)
	if config.MailProvider == Resend {
		config.ResendAPIKey = reader.secret("RESEND_API_KEY", 1)
		if bytes.IndexFunc(config.ResendAPIKey, func(char rune) bool { return char < '!' || char > '~' }) >= 0 {
			reader.problem("RESEND_API_KEY must contain printable non-space ASCII")
		}
	}
	config.MailFrom = reader.value("MAIL_FROM", "")
	if address, err := mail.ParseAddress(config.MailFrom); config.MailFrom != "" && (err != nil || address.Address != config.MailFrom) {
		reader.problem("MAIL_FROM must be a single bare address")
	}
}

func (reader *reader) site(config *Config) {
	config.AppName = reader.value("APP_NAME", "")
	if !utf8.ValidString(config.AppName) || strings.IndexFunc(config.AppName, unicode.IsControl) >= 0 {
		reader.problem("APP_NAME must be single-line text")
	}
	config.AppBaseURL = reader.value("APP_BASE_URL", "")
	if origin := config.AppBaseURL; origin != "" && (!validOrigin(origin) || !sentByBrowsers(origin) || config.MailProvider == Resend && !strings.HasPrefix(origin, "https://")) {
		reader.problem("APP_BASE_URL must be a canonical site origin using HTTPS for resend")
	}
}

func (reader *reader) sealKey() []byte {
	encoded := string(reader.secret("TOKEN_SEAL_KEY", 1))
	if encoded == "" {
		return nil
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != sealBytes || base64.StdEncoding.EncodeToString(key) != encoded {
		reader.problem("TOKEN_SEAL_KEY must encode 32 bytes in base64")
		return nil
	}
	return key
}
