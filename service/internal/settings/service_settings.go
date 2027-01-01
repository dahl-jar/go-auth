package settings

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
)

const (
	Resend = "resend"
	Log    = "log"
)

type Config struct {
	MailProvider              string
	MailFrom                  string
	AppName                   string
	AppBaseURL                string
	ResendAPIKey              []byte
	TokenSealKey              []byte
	PasswordMinLength         int
	DeletionGracePeriod       time.Duration
	DBHost                    string
	DBName                    string
	DBUsername                string
	DBPassword                string
	DBSSLMode                 string
	JWTIssuer                 string
	JWTAudience               string
	RoutePrefix               string
	VisitorAddressHeader      string
	PasswordHash              string
	ListenAddress             string
	MetricsAddress            string
	DBPort                    uint16
	DBMaxConnections          int32
	PasswordChecksAtOnce      int
	JWTSecret                 []byte
	TokenHashKey              []byte
	FrontendOrigins           []string
	TrustedProxies            []netip.Prefix
	AccessTokenLifetime       time.Duration
	SessionLifetime           time.Duration
	RememberedSessionLifetime time.Duration
	SessionIdleLimit          time.Duration
}

const (
	defaultPort        = 5432
	defaultConnections = 10
	defaultChecks      = 4
	maxPort            = 65535
	maxCount           = math.MaxInt32
	defaultSSLMode     = "verify-full"
	defaultHash        = "argon2id"
	jwtKeyBytes        = 32
	defaultAccess      = 15 * time.Minute
	defaultSession     = 24 * time.Hour
	defaultRemembered  = 720 * time.Hour
	defaultIdle        = 168 * time.Hour
	minLifetime        = time.Second
	maxLifetime        = 720 * time.Hour
	redacted           = "[redacted]"
)

func (config Config) Format(state fmt.State, _ rune) { _, _ = fmt.Fprint(state, redacted) }
func (config Config) LogValue() slog.Value           { return slog.StringValue(redacted) }

type reader struct {
	lookup   func(string) (string, bool)
	problems []string
}

func (reader *reader) database(config *Config) {
	config.DBHost = reader.value("DB_HOST", "")
	if config.DBHost != "" && !validHost(config.DBHost) {
		reader.problem("DB_HOST must be a hostname or IP address")
	}
	config.DBName = reader.value("DB_NAME", "")
	config.DBUsername = reader.value("DB_USERNAME", "")
	config.DBPassword = string(reader.secret("DB_PASSWORD", 1))
	if port := reader.number("DB_PORT", defaultPort, maxPort); port > 0 && port <= maxPort {
		config.DBPort = uint16(port)
	}
	config.DBSSLMode = reader.choice("DB_SSL_MODE", defaultSSLMode, "disable", "allow", "prefer", "require", "verify-ca", "verify-full")
	if count := reader.number("DB_MAX_CONNECTIONS", defaultConnections, maxCount); count > 0 && count <= maxCount {
		config.DBMaxConnections = int32(count)
	}
}

func Read(lookup func(string) (string, bool)) (Config, error) {
	reader := reader{lookup: lookup}
	var config Config
	reader.database(&config)
	config.JWTSecret = reader.secret("JWT_SECRET", jwtKeyBytes)
	config.TokenHashKey = reader.secret("TOKEN_HASH_KEY", opaquetoken.MinKeyBytes)
	config.JWTIssuer = reader.value("JWT_ISSUER", "")
	config.JWTAudience = reader.value("JWT_AUDIENCE", "")
	config.AccessTokenLifetime = reader.lifetime("ACCESS_TOKEN_LIFETIME", defaultAccess)
	config.SessionLifetime = reader.lifetime("SESSION_LIFETIME", defaultSession)
	config.RememberedSessionLifetime = reader.lifetime("REMEMBERED_SESSION_LIFETIME", defaultRemembered)
	config.SessionIdleLimit = reader.lifetime("SESSION_IDLE_LIMIT", defaultIdle)
	if config.SessionIdleLimit > 0 && config.AccessTokenLifetime >= config.SessionIdleLimit {
		reader.problem("ACCESS_TOKEN_LIFETIME must be shorter than SESSION_IDLE_LIMIT")
	}
	config.FrontendOrigins = reader.origins()
	reader.accounts(&config)
	config.RoutePrefix = reader.prefix()
	config.TrustedProxies = reader.proxies()
	config.VisitorAddressHeader = reader.header()
	config.PasswordHash = reader.choice("PASSWORD_HASH", defaultHash, defaultHash, "bcrypt")
	if config.PasswordHash == "bcrypt" && config.PasswordMinLength > bcryptLimit {
		reader.problem("PASSWORD_MIN_LENGTH must not exceed 72 for bcrypt")
	}
	config.PasswordChecksAtOnce = reader.number("PASSWORD_CHECKS_AT_ONCE", defaultChecks, maxCount)
	config.ListenAddress = reader.address("LISTEN_ADDRESS", defaultListen)
	config.MetricsAddress = reader.address("METRICS_ADDRESS", defaultMetrics)
	if config.ListenAddress != "" && config.MetricsAddress == config.ListenAddress {
		reader.problem("METRICS_ADDRESS must differ from LISTEN_ADDRESS")
	}
	if len(reader.problems) > 0 {
		return Config{}, errors.New("invalid settings: " + strings.Join(reader.problems, "; "))
	}
	return config, nil
}

func (reader *reader) problem(message string) { reader.problems = append(reader.problems, message) }

func (reader *reader) value(name, fallback string) string {
	value, present := reader.lookup(name)
	if !present {
		value = fallback
	}
	value = strings.TrimSpace(value)
	if value == "" {
		if fallback == "" {
			reader.problem(name + " is required")
		} else {
			reader.problem(name + " must not be empty")
		}
	}
	return value
}

func (reader *reader) secret(name string, minimum int) []byte {
	direct, present := reader.lookup(name)
	file, fromFile := reader.lookup(name + "_FILE")
	switch {
	case present && fromFile:
		reader.problem("set only one of " + name + " and " + name + "_FILE")
		return nil
	case !present && !fromFile:
		reader.problem("set " + name + " or " + name + "_FILE")
		return nil
	}
	value := []byte(direct)
	if fromFile {
		name += "_FILE"
		data, err := os.ReadFile(strings.TrimSpace(file))
		if err != nil {
			reader.problem("cannot read " + name)
			return nil
		}
		value = bytes.TrimSuffix(data, []byte("\n"))
		if len(value) < len(data) {
			value = bytes.TrimSuffix(value, []byte("\r"))
		}
	}
	if len(value) < minimum {
		unit := "bytes"
		if minimum == 1 {
			unit = "byte"
		}
		reader.problem(fmt.Sprintf("%s must contain at least %d %s", name, minimum, unit))
	}
	return value
}

func decimal(value string, maximum int) int {
	number, err := strconv.ParseUint(value, 10, 32)
	if err != nil || maximum < 1 || number > uint64(maximum) {
		return 0
	}
	return int(number)
}

func (reader *reader) number(name string, fallback, maximum int) int {
	value := reader.value(name, strconv.Itoa(fallback))
	number := decimal(value, maximum)
	if value != "" && number == 0 {
		reader.problem(fmt.Sprintf("%s must be an integer from 1 to %d", name, maximum))
	}
	return number
}

func (reader *reader) lifetime(name string, fallback time.Duration) time.Duration {
	value := reader.value(name, fallback.String())
	if value == "" {
		return 0
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < minLifetime || duration > maxLifetime {
		reader.problem(name + " must be a duration from 1s to 720h")
		return 0
	}
	return duration
}

func (reader *reader) choice(name, fallback string, choices ...string) string {
	value := reader.value(name, fallback)
	if value != "" && !slices.Contains(choices, value) {
		reader.problem(name + " must be one of " + strings.Join(choices, ", "))
	}
	return value
}
