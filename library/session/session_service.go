package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	defaultSessionLifetime    = 24 * time.Hour
	maxLifetime               = 30 * 24 * time.Hour
	defaultRememberedLifetime = maxLifetime
	defaultIdleLimit          = 7 * 24 * time.Hour
	minLifetime               = time.Second
	userKey                   = "user_id"
	reasonKey                 = "reason"
	loginRefused              = "refused login"
	refreshRefused            = "refused refresh"
	unverified                = "email not verified"
	missingOwner              = "owner not found"
)

type Config struct {
	Store              Store
	Passwords          *password.Hasher
	AccessTokens       *accesstoken.Issuer
	TokenHashKey       []byte
	RememberedLifetime time.Duration
	SessionLifetime    time.Duration
	IdleLimit          time.Duration
	Now                func() time.Time
	Logger             *slog.Logger
}

type LoginInput struct {
	Identifier string `json:"-"`
	Password   string `json:"-"`
	Remember   bool
}

type Grant struct {
	UserID           int64
	AccessToken      string `json:"-"`
	RefreshToken     string `json:"-"`
	RefreshExpiresAt time.Time
	Persistent       bool
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = Config{}

func (config Config) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

var _ slog.LogValuer = LoginInput{}

func (input LoginInput) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = LoginInput{}

func (input LoginInput) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

var _ slog.LogValuer = Grant{}

func (grant Grant) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ fmt.Formatter = Grant{}

func (grant Grant) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

type Service struct {
	config Config
	tokens *opaquetoken.Hasher
}

func (config Config) validate() error {
	switch {
	case config.Store == nil:
		return errors.New("session: missing session store")
	case config.Passwords == nil:
		return errors.New("session: missing password hasher")
	case config.AccessTokens == nil:
		return errors.New("session: missing access tokens")
	case len(config.TokenHashKey) < opaquetoken.MinKeyBytes:
		return fmt.Errorf("session: token hash key requires %d bytes or more", opaquetoken.MinKeyBytes)
	}
	if err := config.validateLifetimes(); err != nil {
		return err
	}
	if config.AccessTokens.Lifetime() >= config.IdleLimit {
		return errors.New("session: access token lifetime must be shorter than idle limit")
	}
	return nil
}

func (config Config) validateLifetimes() error {
	switch {
	case config.RememberedLifetime < 0:
		return errors.New("session: negative remembered lifetime")
	case config.RememberedLifetime < minLifetime:
		return errors.New("session: remembered lifetime requires at least one second")
	case config.RememberedLifetime > maxLifetime:
		return errors.New("session: remembered lifetime exceeds 30 days")
	case config.SessionLifetime < 0:
		return errors.New("session: negative session lifetime")
	case config.SessionLifetime < minLifetime:
		return errors.New("session: session lifetime requires at least one second")
	case config.SessionLifetime > maxLifetime:
		return errors.New("session: session lifetime exceeds 30 days")
	case config.IdleLimit < 0:
		return errors.New("session: negative idle limit")
	case config.IdleLimit < minLifetime:
		return errors.New("session: idle limit requires at least one second")
	case config.IdleLimit > maxLifetime:
		return errors.New("session: idle limit exceeds 30 days")
	}
	return nil
}

func NewService(config Config) (*Service, error) {
	if config.SessionLifetime == 0 {
		config.SessionLifetime = defaultSessionLifetime
	}
	if config.RememberedLifetime == 0 {
		config.RememberedLifetime = defaultRememberedLifetime
	}
	if config.IdleLimit == 0 {
		config.IdleLimit = defaultIdleLimit
	}
	if err := config.validate(); err != nil {
		return nil, err
	}
	tokens, err := opaquetoken.NewHasher(config.TokenHashKey)
	if err != nil {
		return nil, err
	}
	config.TokenHashKey = nil
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Service{config: config, tokens: tokens}, nil
}

func (service *Service) Login(ctx context.Context, input LoginInput) (Grant, error) {
	input.Identifier = strings.TrimSpace(input.Identifier)
	verifiedUser, replacementHash, err := service.authenticate(ctx, input)
	if err != nil {
		return Grant{}, err
	}
	var grant Grant
	err = service.config.Store.InTransaction(ctx, func(transaction Tx) error {
		user, err := service.confirm(ctx, transaction, input.Identifier, verifiedUser, replacementHash)
		if err != nil {
			return err
		}
		now := service.config.Now()
		lifetime := service.config.SessionLifetime
		if input.Remember {
			lifetime = service.config.RememberedLifetime
		}
		newToken := NewRefreshToken{UserID: user.ID, IssuedAt: now, SessionExpiresAt: now.Add(lifetime).Truncate(time.Microsecond), Persistent: input.Remember, SessionID: uuid.NewV4().String()}
		grant, _, err = service.grant(ctx, transaction, newToken, user.CredentialVersion, opaquetoken.New())
		return err
	})
	if err != nil {
		return Grant{}, err
	}
	service.config.Logger.InfoContext(ctx, "logged in", userKey, grant.UserID)
	return grant, nil
}

func (service *Service) authenticate(ctx context.Context, input LoginInput) (StoredUser, string, error) {
	identifier := input.Identifier
	var user StoredUser
	err := ErrUserNotFound
	if utf8.ValidString(identifier) && !strings.ContainsRune(identifier, '\x00') {
		user, err = service.config.Store.UserByIdentifier(ctx, identifier, strings.ToLower(identifier))
	}
	if errors.Is(err, ErrUserNotFound) {
		if err := service.config.Passwords.VerifyAbsentUser(ctx, input.Password); err != nil {
			return StoredUser{}, "", err
		}
		service.config.Logger.WarnContext(ctx, loginRefused, reasonKey, "user not found")
		return StoredUser{}, "", ErrInvalidCredentials
	}
	if err != nil {
		return StoredUser{}, "", err
	}
	match, err := service.config.Passwords.Verify(ctx, input.Password, user.PasswordHash)
	if err != nil {
		return StoredUser{}, "", err
	}
	if !match.Matches {
		service.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, "wrong password")
		return StoredUser{}, "", ErrInvalidCredentials
	}
	if !user.EmailVerified {
		service.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, unverified)
		return StoredUser{}, "", ErrEmailNotVerified
	}
	if !match.NeedsRehash {
		return user, "", nil
	}
	passwordHash, err := service.config.Passwords.Hash(ctx, input.Password)
	return user, passwordHash, err
}

func (service *Service) confirm(ctx context.Context, transaction Tx, identifier string, verifiedUser StoredUser, replacementHash string) (StoredUser, error) {
	user, err := transaction.LockUserByIdentifier(ctx, identifier, strings.ToLower(identifier))
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return StoredUser{}, err
	}
	if err != nil || user.ID != verifiedUser.ID || user.PasswordHash != verifiedUser.PasswordHash {
		service.config.Logger.WarnContext(ctx, loginRefused, userKey, verifiedUser.ID, reasonKey, "credentials changed")
		return StoredUser{}, ErrInvalidCredentials
	}
	if !user.EmailVerified {
		service.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, unverified)
		return StoredUser{}, ErrEmailNotVerified
	}
	if replacementHash != "" {
		if err := transaction.ReplacePasswordHash(ctx, user.ID, replacementHash); err != nil {
			return StoredUser{}, err
		}
	}
	return user, nil
}

func (service *Service) grant(ctx context.Context, transaction Tx, newToken NewRefreshToken, credentialVersion int, refreshToken string) (Grant, int64, error) {
	newToken.ExpiresAt = newToken.IssuedAt.Add(service.config.IdleLimit).Truncate(time.Microsecond)
	if newToken.SessionExpiresAt.Before(newToken.ExpiresAt) {
		newToken.ExpiresAt = newToken.SessionExpiresAt
	}
	newToken.TokenHash = service.tokens.Digest(refreshToken)
	tokenID, err := transaction.InsertRefreshToken(ctx, newToken)
	if err != nil {
		return Grant{}, 0, err
	}
	grant, err := service.issueGrant(Grant{
		UserID: newToken.UserID, RefreshToken: refreshToken,
		RefreshExpiresAt: newToken.ExpiresAt, Persistent: newToken.Persistent,
	}, credentialVersion, newToken.SessionID)
	return grant, tokenID, err
}

func (service *Service) issueGrant(grant Grant, credentialVersion int, sessionID string) (Grant, error) {
	accessToken, err := service.config.AccessTokens.Issue(grant.UserID, credentialVersion, sessionID)
	if err != nil {
		return Grant{}, err
	}
	grant.AccessToken = accessToken
	return grant, nil
}

func (service *Service) Logout(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	tokenHash := service.tokens.Digest(refreshToken)
	var changed bool
	err := service.config.Store.InTransaction(ctx, func(transaction Tx) error {
		var err error
		changed, err = transaction.RevokeRefreshToken(ctx, tokenHash, service.config.Now())
		return err
	})
	if err == nil && changed {
		service.config.Logger.InfoContext(ctx, "logged out")
	}
	return err
}

func (service *Service) CheckAccessToken(ctx context.Context, accessToken string) (int64, error) {
	claims, err := service.config.AccessTokens.Parse(accessToken)
	if err != nil {
		return 0, err
	}
	credentialVersion, active, err := service.config.Store.AccessState(ctx, claims.UserID, claims.SessionID, service.config.Now())
	if errors.Is(err, ErrUserNotFound) {
		return 0, fmt.Errorf("%w: user not found", accesstoken.ErrInvalid)
	}
	if err != nil {
		return 0, err
	}
	if credentialVersion != claims.CredentialVersion {
		return 0, fmt.Errorf("%w: credential version mismatch", accesstoken.ErrInvalid)
	}
	if !active {
		return 0, fmt.Errorf("%w: session ended", accesstoken.ErrInvalid)
	}
	return claims.UserID, nil
}

func (service *Service) RevokeAll(ctx context.Context, userID int64) error {
	var found bool
	err := service.config.Store.InTransaction(ctx, func(transaction Tx) error {
		var err error
		found, err = transaction.RevokeUserRefreshTokens(ctx, userID, service.config.Now())
		return err
	})
	if err == nil && found {
		service.config.Logger.InfoContext(ctx, "revoked sessions", userKey, userID)
	}
	return err
}
