package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	opaquetoken "github.com/dahl-jar/go-auth/library/opaque-token"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	defaultSessionLifetime    = 24 * time.Hour
	defaultRememberedLifetime = 30 * defaultSessionLifetime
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
	Now                func() time.Time
	Logger             *slog.Logger
}

type LoginInput struct {
	Identifier string
	Password   string
	Remember   bool
}

type Grant struct {
	UserID           int64
	AccessToken      string
	RefreshToken     string
	RefreshExpiresAt time.Time
	Persistent       bool
}

var _ slog.LogValuer = Config{}

func (config Config) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ slog.LogValuer = LoginInput{}

func (input LoginInput) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

var _ slog.LogValuer = Grant{}

func (grant Grant) LogValue() slog.Value {
	return slog.StringValue(redacted)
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
	case config.RememberedLifetime < 0:
		return errors.New("session: negative remembered lifetime")
	case config.RememberedLifetime < minLifetime:
		return errors.New("session: remembered lifetime requires at least one second")
	case config.SessionLifetime < 0:
		return errors.New("session: negative session lifetime")
	case config.SessionLifetime < minLifetime:
		return errors.New("session: session lifetime requires at least one second")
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
		expires := now.Add(lifetime).Truncate(time.Microsecond)
		newToken := NewRefreshToken{UserID: user.ID, IssuedAt: now, ExpiresAt: expires, Persistent: input.Remember}
		grant, _, err = service.grant(ctx, transaction, newToken, user.CredentialVersion)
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

func (service *Service) grant(ctx context.Context, transaction Tx, newToken NewRefreshToken, credentialVersion int) (Grant, int64, error) {
	refreshToken := opaquetoken.New()
	newToken.TokenHash = service.tokens.Digest(refreshToken)
	tokenID, err := transaction.InsertRefreshToken(ctx, newToken)
	if err != nil {
		return Grant{}, 0, err
	}
	accessToken, err := service.config.AccessTokens.Issue(newToken.UserID, credentialVersion)
	if err != nil {
		return Grant{}, 0, err
	}
	return Grant{UserID: newToken.UserID, AccessToken: accessToken, RefreshToken: refreshToken, RefreshExpiresAt: newToken.ExpiresAt, Persistent: newToken.Persistent}, tokenID, nil
}

func (service *Service) Refresh(ctx context.Context, refreshToken string) (Grant, error) {
	if refreshToken == "" {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, "empty token")
		return Grant{}, ErrInvalidRefreshToken
	}
	tokenHash := service.tokens.Digest(refreshToken)
	var grant Grant
	var replayOwnerID *int64
	err := service.config.Store.InTransaction(ctx, func(transaction Tx) error {
		var err error
		grant, replayOwnerID, err = service.rotate(ctx, transaction, tokenHash)
		return err
	})
	if replayOwnerID != nil {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, *replayOwnerID, reasonKey, "token replay")
		if err != nil {
			return Grant{}, errors.Join(ErrInvalidRefreshToken, err)
		}
		return Grant{}, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, err
	}
	service.config.Logger.InfoContext(ctx, "rotated refresh token", userKey, grant.UserID)
	return grant, nil
}

func (storedToken StoredRefreshToken) wasRotated() bool {
	return storedToken.RevokedAt != nil && storedToken.ReplacedBy != nil
}

func (storedToken StoredRefreshToken) inactiveReason(now time.Time) string {
	if storedToken.RevokedAt != nil {
		return "token revoked"
	}
	if !now.Before(storedToken.ExpiresAt) {
		return "token expired"
	}
	return ""
}

func (service *Service) rotate(ctx context.Context, transaction Tx, tokenHash string) (Grant, *int64, error) {
	userID, credentialVersion, deleted, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrUserNotFound) {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, nil, err
	}
	token, err := transaction.LockRefreshToken(ctx, tokenHash)
	if errors.Is(err, ErrRefreshTokenNotFound) {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, userID, reasonKey, "token not found")
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, nil, err
	}
	now := service.config.Now()
	if token.wasRotated() {
		_, err := transaction.RevokeUserRefreshTokens(ctx, userID, now)
		return Grant{}, &userID, err
	}
	if deleted {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if reason := token.inactiveReason(now); reason != "" {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, userID, reasonKey, reason)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	newToken := NewRefreshToken{UserID: userID, IssuedAt: now, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent}
	grant, replacementID, err := service.grant(ctx, transaction, newToken, credentialVersion)
	if err != nil {
		return Grant{}, nil, err
	}
	if err := transaction.MarkRefreshTokenRotated(ctx, token.ID, replacementID, now); err != nil {
		return Grant{}, nil, err
	}
	return grant, nil, nil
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
	credentialVersion, err := service.config.Store.CredentialVersion(ctx, claims.UserID)
	if errors.Is(err, ErrUserNotFound) {
		return 0, fmt.Errorf("%w: user not found", accesstoken.ErrInvalid)
	}
	if err != nil {
		return 0, err
	}
	if credentialVersion != claims.CredentialVersion {
		return 0, fmt.Errorf("%w: credential version mismatch", accesstoken.ErrInvalid)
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
