package accesstoken

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"time"
	"uuid"

	"github.com/golang-jwt/jwt/v5"
)

const redacted = "[redacted]"

const (
	maxTokenBytes      = 4096
	minimumSecretBytes = 32
	minimumLifetime    = time.Second
	algorithm          = "alg"
	wrongIssuer        = "wrong issuer"
	wrongAudience      = "wrong audience"
	malformed          = "malformed"
	badSessionID       = "bad sid"
)

var ErrInvalid = errors.New("invalid access token")

type Config struct {
	Secret   []byte
	Issuer   string
	Audience string
	Lifetime time.Duration
	Now      func() time.Time
}

var _ fmt.Formatter = Config{}

func (config Config) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

type Claims struct {
	UserID            int64
	CredentialVersion int
	SessionID         string
}

type Issuer struct {
	config Config
	secret func() []byte
	parser *jwt.Parser
}

var _ fmt.Formatter = Issuer{}

func (issuer Issuer) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, redacted)
}

type accessClaims struct {
	jwt.RegisteredClaims
	SessionID         string `json:"sid"`
	CredentialVersion *int   `json:"cv"`
}

func NewIssuer(config Config) (*Issuer, error) {
	switch {
	case len(config.Secret) < minimumSecretBytes:
		return nil, errors.New("access token secret must contain at least 32 bytes")
	case config.Issuer == "":
		return nil, errors.New("access token issuer is required")
	case config.Audience == "":
		return nil, errors.New("access token audience is required")
	case config.Lifetime < minimumLifetime:
		return nil, errors.New("access token lifetime must be at least one second")
	}

	secret := bytes.Clone(config.Secret)
	config.Secret = nil
	if config.Now == nil {
		config.Now = time.Now
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(config.Issuer),
		jwt.WithAudience(config.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(config.Now),
	)
	return &Issuer{config: config, secret: func() []byte { return secret }, parser: parser}, nil
}

func (issuer *Issuer) Lifetime() time.Duration {
	return issuer.config.Lifetime
}

func (issuer *Issuer) Issue(userID int64, credentialVersion int, sessionID string) (string, error) {
	if !validSessionID(sessionID) {
		return "", fmt.Errorf("%w: %s", ErrInvalid, badSessionID)
	}
	now := issuer.config.Now()
	claims := accessClaims{
		Issuer:            issuer.config.Issuer,
		Audience:          jwt.ClaimStrings{issuer.config.Audience},
		Subject:           strconv.FormatInt(userID, 10),
		ID:                uuid.NewV4().String(),
		IssuedAt:          jwt.NewNumericDate(now),
		ExpiresAt:         jwt.NewNumericDate(now.Add(issuer.config.Lifetime)),
		CredentialVersion: &credentialVersion,
		SessionID:         sessionID,
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(issuer.secret())
	if err != nil {
		return "", err
	}
	if len(token) > maxTokenBytes {
		return "", errors.New("access token exceeds size limit")
	}
	return token, nil
}

func (issuer *Issuer) Parse(token string) (Claims, error) {
	if len(token) > maxTokenBytes {
		return invalid(malformed)
	}
	var claims accessClaims
	parsedToken, err := issuer.parser.ParseWithClaims(token, &claims, issuer.signingKey)
	if err != nil {
		return invalid(reason(err, parsedToken, &claims))
	}
	if parsedToken == nil || !parsedToken.Valid {
		return invalid(malformed)
	}
	if claims.CredentialVersion == nil {
		return invalid("missing cv")
	}
	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil {
		return invalid("bad sub")
	}
	if !validSessionID(claims.SessionID) {
		return invalid(badSessionID)
	}
	return Claims{UserID: userID, CredentialVersion: *claims.CredentialVersion, SessionID: claims.SessionID}, nil
}

func validSessionID(sessionID string) bool {
	parsed, err := uuid.Parse(sessionID)
	return err == nil && parsed != uuid.Nil() && parsed.String() == sessionID
}

func (issuer *Issuer) signingKey(_ *jwt.Token) (any, error) {
	return issuer.secret(), nil
}

func invalid(reason string) (Claims, error) {
	return Claims{}, fmt.Errorf("%w: %s", ErrInvalid, reason)
}

func reason(err error, token *jwt.Token, claims *accessClaims) string {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return "expired"
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return "not yet valid"
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		if token != nil && token.Header[algorithm] != jwt.SigningMethodHS256.Alg() {
			return "wrong algorithm"
		}
		return "bad signature"
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return wrongIssuer
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return wrongAudience
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing):
		return missingClaim(claims)
	default:
		return malformed
	}
}

func missingClaim(claims *accessClaims) string {
	if claims.ExpiresAt == nil {
		return "missing expiry"
	}
	if claims.Issuer == "" {
		return wrongIssuer
	}
	return wrongAudience
}
