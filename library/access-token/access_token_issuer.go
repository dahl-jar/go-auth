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

const (
	maxTokenBytes      = 4096
	minimumSecretBytes = 32
	subjectBase        = 10
	subjectBits        = 64
	empty              = ""
	minimumLifetime    = time.Second
	shortSecret        = "access token secret must contain at least 32 bytes"
	missingIssuer      = "access token issuer is required"
	missingAudience    = "access token audience is required"
	invalidLifetime    = "access token lifetime must be at least one second"
	invalidToken       = "invalid access token"
	tokenTooLarge      = "access token exceeds size limit"
	reasonFormat       = "%w: %s"
	algorithm          = "alg"
	expired            = "expired"
	notYetValid        = "not yet valid"
	badSignature       = "bad signature"
	wrongAlgorithm     = "wrong algorithm"
	wrongIssuer        = "wrong issuer"
	wrongAudience      = "wrong audience"
	missingExpiry      = "missing expiry"
	missingVersion     = "missing cv"
	badSubject         = "bad sub"
	malformed          = "malformed"
)

var ErrInvalid = errors.New(invalidToken)

type Config struct {
	Secret   []byte
	Issuer   string
	Audience string
	Lifetime time.Duration
	Now      func() time.Time
}

type Claims struct {
	UserID            int64
	CredentialVersion int
}

type Issuer struct {
	config Config
	parser *jwt.Parser
}

type accessClaims struct {
	jwt.RegisteredClaims
	CredentialVersion *int `json:"cv"`
}

func NewIssuer(config Config) (*Issuer, error) {
	switch {
	case len(config.Secret) < minimumSecretBytes:
		return nil, errors.New(shortSecret)
	case config.Issuer == empty:
		return nil, errors.New(missingIssuer)
	case config.Audience == empty:
		return nil, errors.New(missingAudience)
	case config.Lifetime < minimumLifetime:
		return nil, errors.New(invalidLifetime)
	}

	config.Secret = bytes.Clone(config.Secret)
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
	return &Issuer{config: config, parser: parser}, nil
}

func (i *Issuer) Issue(userID int64, credentialVersion int) (string, error) {
	now := i.config.Now()
	claims := accessClaims{
		Issuer:            i.config.Issuer,
		Audience:          jwt.ClaimStrings{i.config.Audience},
		Subject:           strconv.FormatInt(userID, subjectBase),
		ID:                uuid.NewV4().String(),
		IssuedAt:          jwt.NewNumericDate(now),
		ExpiresAt:         jwt.NewNumericDate(now.Add(i.config.Lifetime)),
		CredentialVersion: &credentialVersion,
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(i.config.Secret)
	if err != nil {
		return empty, err
	}
	if len(token) > maxTokenBytes {
		return empty, errors.New(tokenTooLarge)
	}
	return token, nil
}

func (i *Issuer) Parse(token string) (Claims, error) {
	if len(token) > maxTokenBytes {
		return invalid(malformed)
	}
	var claims accessClaims
	parsed, err := i.parser.ParseWithClaims(token, &claims, i.signingKey)
	if err != nil {
		return invalid(reason(err, parsed, &claims))
	}
	if parsed == nil || !parsed.Valid {
		return invalid(malformed)
	}
	if claims.CredentialVersion == nil {
		return invalid(missingVersion)
	}
	userID, err := strconv.ParseInt(claims.Subject, subjectBase, subjectBits)
	if err != nil {
		return invalid(badSubject)
	}
	return Claims{UserID: userID, CredentialVersion: *claims.CredentialVersion}, nil
}

func (i *Issuer) signingKey(_ *jwt.Token) (any, error) {
	return i.config.Secret, nil
}

func invalid(reason string) (Claims, error) {
	return Claims{}, fmt.Errorf(reasonFormat, ErrInvalid, reason)
}

func reason(err error, token *jwt.Token, claims *accessClaims) string {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return expired
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return notYetValid
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		if token != nil && token.Header[algorithm] != jwt.SigningMethodHS256.Alg() {
			return wrongAlgorithm
		}
		return badSignature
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
		return missingExpiry
	}
	if claims.Issuer == empty {
		return wrongIssuer
	}
	return wrongAudience
}
