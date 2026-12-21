package sessionhttp

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/dahl-jar/go-auth/library/session"
)

type Config struct {
	Sessions          *session.Service
	RefreshPath       string
	AccessCookieName  string
	RefreshCookieName string
	SameSite          http.SameSite
	MaxBodyBytes      int64
	TrustedOrigins    []string
	Logger            *slog.Logger
	OnError           func(ctx context.Context, err error)
	LoginLimit        func(http.Handler) http.Handler
}

type Handlers struct {
	config      Config
	crossOrigin *http.CrossOriginProtection
}

const (
	defaultAccessCookieName        = "__Host-access"
	defaultRefreshCookieName       = "__Secure-refresh"
	defaultMaxBodyBytes      int64 = 4096
	hostCookiePrefix               = "__Host-"
)

func NewHandlers(config Config) (*Handlers, error) {
	if config.AccessCookieName == "" {
		config.AccessCookieName = defaultAccessCookieName
	}
	if config.RefreshCookieName == "" {
		config.RefreshCookieName = defaultRefreshCookieName
	}
	if config.SameSite == 0 {
		config.SameSite = http.SameSiteStrictMode
	}
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = defaultMaxBodyBytes
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	if err := config.validate(); err != nil {
		return nil, err
	}

	policy := http.NewCrossOriginProtection()
	for _, origin := range config.TrustedOrigins {
		if err := policy.AddTrustedOrigin(origin); err != nil {
			return nil, errTrustedOrigins
		}
	}
	config.TrustedOrigins = nil
	return &Handlers{config: config, crossOrigin: policy}, nil
}

func (config Config) validate() error {
	if config.Sessions == nil {
		return errMissingSessions
	}
	if !strings.HasPrefix(config.RefreshPath, "/") {
		return errRefreshPath
	}
	if config.SameSite != http.SameSiteStrictMode && config.SameSite != http.SameSiteLaxMode {
		return errSameSite
	}
	if config.MaxBodyBytes < 0 {
		return errMaxBodyBytes
	}
	return config.validateCookies()
}

func (config Config) validateCookies() error {
	cookie := &http.Cookie{Name: config.AccessCookieName, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if err := cookie.Valid(); err != nil {
		return errAccessCookieName
	}
	cookie.Name = config.RefreshCookieName
	if err := cookie.Valid(); err != nil {
		return errRefreshCookieName
	}
	if config.AccessCookieName == config.RefreshCookieName {
		return errEqualCookieNames
	}
	if config.RefreshPath != "/" && len(config.RefreshCookieName) >= len(hostCookiePrefix) &&
		strings.EqualFold(config.RefreshCookieName[:len(hostCookiePrefix)], hostCookiePrefix) {
		return errHostRefreshPath
	}
	cookie.Path = config.RefreshPath
	if err := cookie.Valid(); err != nil {
		return errRefreshPathBytes
	}
	return nil
}

func (handlers *Handlers) requireBuilt() {
	if handlers == nil || handlers.crossOrigin == nil {
		panic("sessionhttp: uninitialized handlers")
	}
}
