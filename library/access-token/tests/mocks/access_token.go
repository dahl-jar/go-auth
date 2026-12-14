package mocks

import (
	"time"
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
)

const (
	issuerField     = "iss"
	audienceField   = "aud"
	subject         = "sub"
	version         = "cv"
	issuedAt        = "iat"
	expiry          = "exp"
	identifierField = "jti"
	javaUUID        = "b26b119c-3737-45d9-8693-fce30316d3bd"
)

const (
	ShortLifetime  = 500 * time.Millisecond
	AccessIssuer   = "example-issuer"
	AccessAudience = "example-api"
	AccessLifetime = 2 * time.Hour
	AccessStart    = 1700000000
	AccessEnd      = 1700007200
	AccessKeyBytes = 32
	AccessUserID   = 4294967297
	AccessVersion  = 7
)

func AccessConfig() accesstoken.Config {
	firstHalf, secondHalf := uuid.NewV4(), uuid.NewV4()
	return accesstoken.Config{
		Secret:   append(firstHalf[:], secondHalf[:]...),
		Issuer:   AccessIssuer,
		Audience: AccessAudience,
		Lifetime: AccessLifetime,
		Now:      func() time.Time { return time.Unix(AccessStart, 0) },
	}
}

func JavaClaims() map[string]any {
	return map[string]any{
		issuerField:     AccessIssuer,
		audienceField:   []string{AccessAudience},
		subject:         "4294967297",
		version:         AccessVersion,
		issuedAt:        AccessStart,
		expiry:          AccessEnd,
		identifierField: javaUUID,
	}
}
