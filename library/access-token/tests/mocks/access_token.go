package mocks

import (
	"time"
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
)

const (
	ShortLifetime   = 500 * time.Millisecond
	AccessIssuer    = "example-issuer"
	AccessAudience  = "example-api"
	AccessLifetime  = 2 * time.Hour
	AccessStart     = 1700000000
	AccessEnd       = 1700007200
	AccessKeyBytes  = 32
	AccessUserID    = 4294967297
	AccessVersion   = 7
	AccessSessionID = "6c467c1d-2def-42eb-a1fb-410cb890b075"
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

func AccessClaims() map[string]any {
	return map[string]any{
		"iss": AccessIssuer,
		"aud": []string{AccessAudience},
		"sub": "4294967297",
		"cv":  AccessVersion,
		"sid": AccessSessionID,
		"iat": AccessStart,
		"exp": AccessEnd,
		"jti": "b26b119c-3737-45d9-8693-fce30316d3bd",
	}
}
