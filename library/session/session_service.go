package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/password"
)

const (
	defaultSessionLifetime    = 24 * time.Hour
	defaultRememberedLifetime = 30 * defaultSessionLifetime
	minLifetime               = time.Second
	minTokenHashKeyBytes      = 32
	nulByte                   = '\x00'
	empty                     = ""
	userKey                   = "user_id"
	reasonKey                 = "reason"
	loginRefused              = "refused login"
	refreshRefused            = "refused refresh"
	loggedIn                  = "logged in"
	rotated                   = "rotated refresh token"
	loggedOut                 = "logged out"
	revokedAll                = "revoked sessions"
	changed                   = "credentials changed"
	absent                    = "user not found"
	wrongPassword             = "wrong password"
	unverified                = "email not verified"
	emptyToken                = "empty token"
	missingOwner              = "owner not found"
	missingToken              = "token not found"
	replay                    = "token replay"
	revoked                   = "token revoked"
	expired                   = "token expired"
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

type Service struct{ config Config }

func (c Config) validate() error {
	switch {
	case c.Store == nil:
		return errors.New("session: missing session store")
	case c.Passwords == nil:
		return errors.New("session: missing password hasher")
	case c.AccessTokens == nil:
		return errors.New("session: missing access tokens")
	case len(c.TokenHashKey) < minTokenHashKeyBytes:
		return errors.New("session: token hash key requires 32 bytes or more")
	case c.RememberedLifetime < 0:
		return errors.New("session: negative remembered lifetime")
	case c.RememberedLifetime < minLifetime:
		return errors.New("session: remembered lifetime requires at least one second")
	case c.SessionLifetime < 0:
		return errors.New("session: negative session lifetime")
	case c.SessionLifetime < minLifetime:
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
	config.TokenHashKey = bytes.Clone(config.TokenHashKey)
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Service{config: config}, nil
}

func (s *Service) Login(ctx context.Context, input LoginInput) (Grant, error) {
	input.Identifier = strings.TrimSpace(input.Identifier)
	verified, replacement, err := s.authenticate(ctx, input)
	if err != nil {
		return Grant{}, err
	}
	var result Grant
	err = s.config.Store.InTransaction(ctx, func(tx Tx) error {
		user, err := s.confirm(ctx, tx, input.Identifier, verified, replacement)
		if err != nil {
			return err
		}
		now := s.config.Now()
		lifetime := s.config.SessionLifetime
		if input.Remember {
			lifetime = s.config.RememberedLifetime
		}
		expires := now.Add(lifetime).Truncate(time.Microsecond)
		row := NewRefreshToken{UserID: user.ID, IssuedAt: now, ExpiresAt: expires, Persistent: input.Remember}
		result, _, err = s.grant(ctx, tx, row, user.CredentialVersion)
		return err
	})
	if err != nil {
		return Grant{}, err
	}
	s.config.Logger.InfoContext(ctx, loggedIn, userKey, result.UserID)
	return result, nil
}

func (s *Service) authenticate(ctx context.Context, input LoginInput) (StoredUser, string, error) {
	identifier := input.Identifier
	var user StoredUser
	err := ErrUserNotFound
	if utf8.ValidString(identifier) && !strings.ContainsRune(identifier, nulByte) {
		user, err = s.config.Store.UserByIdentifier(ctx, identifier, strings.ToLower(identifier))
	}
	if errors.Is(err, ErrUserNotFound) {
		if err := s.config.Passwords.VerifyAbsentUser(ctx, input.Password); err != nil {
			return StoredUser{}, empty, err
		}
		s.config.Logger.WarnContext(ctx, loginRefused, reasonKey, absent)
		return StoredUser{}, empty, ErrInvalidCredentials
	}
	if err != nil {
		return StoredUser{}, empty, err
	}
	match, err := s.config.Passwords.Verify(ctx, input.Password, user.PasswordHash)
	if err != nil {
		return StoredUser{}, empty, err
	}
	if !match.Matches {
		s.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, wrongPassword)
		return StoredUser{}, empty, ErrInvalidCredentials
	}
	if !user.EmailVerified {
		s.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, unverified)
		return StoredUser{}, empty, ErrEmailNotVerified
	}
	if !match.NeedsRehash {
		return user, empty, nil
	}
	hash, err := s.config.Passwords.Hash(ctx, input.Password)
	return user, hash, err
}

func (s *Service) confirm(ctx context.Context, tx Tx, identifier string, verified StoredUser, replacement string) (StoredUser, error) {
	user, err := tx.LockUserByIdentifier(ctx, identifier, strings.ToLower(identifier))
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return StoredUser{}, err
	}
	if err != nil || user.ID != verified.ID || user.PasswordHash != verified.PasswordHash {
		s.config.Logger.WarnContext(ctx, loginRefused, userKey, verified.ID, reasonKey, changed)
		return StoredUser{}, ErrInvalidCredentials
	}
	if !user.EmailVerified {
		s.config.Logger.WarnContext(ctx, loginRefused, userKey, user.ID, reasonKey, unverified)
		return StoredUser{}, ErrEmailNotVerified
	}
	if replacement != empty {
		if err := tx.ReplacePasswordHash(ctx, user.ID, replacement); err != nil {
			return StoredUser{}, err
		}
	}
	return user, nil
}

func (s *Service) grant(ctx context.Context, tx Tx, row NewRefreshToken, version int) (Grant, int64, error) {
	token, err := newOpaqueToken()
	if err != nil {
		return Grant{}, 0, err
	}
	row.TokenHash = hashOpaqueToken(s.config.TokenHashKey, token)
	id, err := tx.InsertRefreshToken(ctx, row)
	if err != nil {
		return Grant{}, 0, err
	}
	access, err := s.config.AccessTokens.Issue(row.UserID, version)
	if err != nil {
		return Grant{}, 0, err
	}
	return Grant{UserID: row.UserID, AccessToken: access, RefreshToken: token, RefreshExpiresAt: row.ExpiresAt, Persistent: row.Persistent}, id, nil
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (Grant, error) {
	if refreshToken == empty {
		s.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, emptyToken)
		return Grant{}, ErrInvalidRefreshToken
	}
	digest := hashOpaqueToken(s.config.TokenHashKey, refreshToken)
	var result Grant
	var owner *int64
	err := s.config.Store.InTransaction(ctx, func(tx Tx) error {
		var err error
		result, owner, err = s.rotate(ctx, tx, digest)
		return err
	})
	if owner != nil {
		s.config.Logger.WarnContext(ctx, refreshRefused, userKey, *owner, reasonKey, replay)
		if err != nil {
			return Grant{}, errors.Join(ErrInvalidRefreshToken, err)
		}
		return Grant{}, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, err
	}
	s.config.Logger.InfoContext(ctx, rotated, userKey, result.UserID)
	return result, nil
}

func (t StoredRefreshToken) wasRotated() bool {
	return t.RevokedAt != nil && t.ReplacedBy != nil
}

func (t StoredRefreshToken) inactiveReason(now time.Time) string {
	if t.RevokedAt != nil {
		return revoked
	}
	if !now.Before(t.ExpiresAt) {
		return expired
	}
	return empty
}

func (s *Service) rotate(ctx context.Context, tx Tx, digest string) (Grant, *int64, error) {
	id, version, deleted, err := tx.LockUserByRefreshTokenHash(ctx, digest)
	if errors.Is(err, ErrUserNotFound) {
		s.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, nil, err
	}
	token, err := tx.LockRefreshToken(ctx, digest)
	if errors.Is(err, ErrRefreshTokenNotFound) {
		s.config.Logger.WarnContext(ctx, refreshRefused, userKey, id, reasonKey, missingToken)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, nil, err
	}
	now := s.config.Now()
	if token.wasRotated() {
		_, err := tx.RevokeUserRefreshTokens(ctx, id, now)
		return Grant{}, &id, err
	}
	if deleted {
		s.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	if reason := token.inactiveReason(now); reason != empty {
		s.config.Logger.WarnContext(ctx, refreshRefused, userKey, id, reasonKey, reason)
		return Grant{}, nil, ErrInvalidRefreshToken
	}
	row := NewRefreshToken{UserID: id, IssuedAt: now, ExpiresAt: token.ExpiresAt, Persistent: token.Persistent}
	result, next, err := s.grant(ctx, tx, row, version)
	if err != nil {
		return Grant{}, nil, err
	}
	if err := tx.MarkRefreshTokenRotated(ctx, token.ID, next, now); err != nil {
		return Grant{}, nil, err
	}
	return result, nil, nil
}

func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	if refreshToken == empty {
		return nil
	}
	digest := hashOpaqueToken(s.config.TokenHashKey, refreshToken)
	var changed bool
	err := s.config.Store.InTransaction(ctx, func(tx Tx) error {
		var err error
		changed, err = tx.RevokeRefreshToken(ctx, digest, s.config.Now())
		return err
	})
	if err == nil && changed {
		s.config.Logger.InfoContext(ctx, loggedOut)
	}
	return err
}

func (s *Service) CheckAccessToken(ctx context.Context, token string) (int64, error) {
	claims, err := s.config.AccessTokens.Parse(token)
	if err != nil {
		return 0, err
	}
	version, err := s.config.Store.CredentialVersion(ctx, claims.UserID)
	if errors.Is(err, ErrUserNotFound) {
		return 0, fmt.Errorf("%w: user not found", accesstoken.ErrInvalid)
	}
	if err != nil {
		return 0, err
	}
	if version != claims.CredentialVersion {
		return 0, fmt.Errorf("%w: credential version mismatch", accesstoken.ErrInvalid)
	}
	return claims.UserID, nil
}

func (s *Service) RevokeAll(ctx context.Context, userID int64) error {
	var found bool
	err := s.config.Store.InTransaction(ctx, func(tx Tx) error {
		var err error
		found, err = tx.RevokeUserRefreshTokens(ctx, userID, s.config.Now())
		return err
	})
	if err == nil && found {
		s.config.Logger.InfoContext(ctx, revokedAll, userKey, userID)
	}
	return err
}
