package accesstokentests

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
)

const (
	empty                   = ""
	zeroNanos               = 0
	zeroLifetime            = 0
	rejectShortKeys         = "should reject short keys"
	requireIssuer           = "should require issuer"
	requireAudience         = "should require audience"
	rejectZeroLifetime      = "should reject zero lifetime"
	rejectNegativeLifetime  = "should reject negative lifetime"
	rejectShortLifetime     = "should reject subsecond lifetime"
	shortLifetime           = 500 * time.Millisecond
	acceptAudienceArray     = "should accept audience array"
	acceptZeroVersion       = "should accept zero version with string audience"
	requireExpiry           = "should require expiry"
	requireVersion          = "should require version"
	requireSubject          = "should require subject"
	rejectWrongIssuer       = "should reject wrong issuer"
	rejectWrongAudience     = "should reject wrong audience"
	rejectFractionalVersion = "should reject fractional version"
	rejectMalformedText     = "should reject malformed text"
	rejectDifferentKey      = "should reject different key"
	accessIssuer            = "example-issuer"
	accessAudience          = "example-api"
	accessLifetime          = 2 * time.Hour
	accessStart             = 1700000000
	accessEnd               = 1700007200
	accessKeyBytes          = 32
	accessUserID            = 4294967297
	accessSubject           = "4294967297"
	accessVersion           = 7
	zeroVersion             = 0
	javaHeader              = `{"alg":"HS256"}`
	javaID                  = "b26b119c-3737-45d9-8693-fce30316d3bd"
	algorithm               = "alg"
	hs256                   = "HS256"
	issuerField             = "iss"
	audienceField           = "aud"
	subject                 = "sub"
	version                 = "cv"
	issuedAt                = "iat"
	expiry                  = "exp"
	tokenID                 = "jti"
	separator               = "."
	invalidPrefix           = "invalid access token: "
	wrongAlgorithm          = "wrong algorithm"
	expired                 = "expired"
	refusal                 = "Parse returned %+v, %v, want zero claims and %q"
	acceptance              = "Parse returned %+v, %v, want %+v and no error"
)

func accessConfig() accesstoken.Config {
	first, second := uuid.NewV4(), uuid.NewV4()
	return accesstoken.Config{
		Secret:   append(first[:], second[:]...),
		Issuer:   accessIssuer,
		Audience: accessAudience,
		Lifetime: accessLifetime,
		Now:      func() time.Time { return time.Unix(accessStart, zeroNanos) },
	}
}

func javaClaims() map[string]any {
	return map[string]any{
		issuerField:   accessIssuer,
		audienceField: []string{accessAudience},
		subject:       accessSubject,
		version:       accessVersion,
		issuedAt:      accessStart,
		expiry:        accessEnd,
		tokenID:       javaID,
	}
}

func signingInput(t *testing.T, header string, claims map[string]any) string {
	t.Helper()
	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + separator + encode(data)
}

func sign(t *testing.T, input string, mac hash.Hash) string {
	t.Helper()
	if _, err := mac.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	return input + separator + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signedAccessToken(t *testing.T, secret []byte, claims map[string]any) string {
	t.Helper()
	return sign(t, signingInput(t, javaHeader, claims), hmac.New(sha256.New, secret))
}

func readAccessToken(secret []byte, token string) (map[string]any, map[string]json.RawMessage, error) {
	const (
		segmentCount = 3
		badCount     = "expected three segments"
		badMAC       = "invalid HMAC-SHA256"
	)
	parts := strings.Split(token, separator)
	if len(parts) != segmentCount {
		return nil, nil, errors.New(badCount)
	}
	var segments [segmentCount][]byte
	for index, part := range parts {
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return nil, nil, err
		}
		segments[index] = decoded
	}
	const (
		headerIndex = iota
		payloadIndex
		macIndex
	)
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte(strings.Join(parts[:macIndex], separator))); err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(mac.Sum(nil), segments[macIndex]) {
		return nil, nil, errors.New(badMAC)
	}
	var header map[string]any
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(segments[headerIndex], &header); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(segments[payloadIndex], &payload); err != nil {
		return nil, nil, err
	}
	return header, payload, nil
}

func newIssuer(t *testing.T, config accesstoken.Config) *accesstoken.Issuer {
	t.Helper()
	issuer, err := accesstoken.NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func TestShouldRejectInvalidAccessSettings(t *testing.T) {
	t.Parallel()
	const (
		shortKey      = accessKeyBytes - 1
		keyError      = "access token secret must contain at least 32 bytes"
		issuerError   = "access token issuer is required"
		audienceError = "access token audience is required"
		lifetimeError = "access token lifetime must be at least one second"
		failure       = "NewIssuer returned %T, %v, want nil and %q"
	)
	for _, tc := range []struct {
		name string
		edit func(*accesstoken.Config)
		want string
	}{
		{rejectShortKeys, func(c *accesstoken.Config) { c.Secret = c.Secret[:shortKey] }, keyError},
		{requireIssuer, func(c *accesstoken.Config) { c.Issuer = empty }, issuerError},
		{requireAudience, func(c *accesstoken.Config) { c.Audience = empty }, audienceError},
		{rejectZeroLifetime, func(c *accesstoken.Config) { c.Lifetime = zeroLifetime }, lifetimeError},
		{rejectNegativeLifetime, func(c *accesstoken.Config) { c.Lifetime = -time.Second }, lifetimeError},
		{rejectShortLifetime, func(c *accesstoken.Config) { c.Lifetime = shortLifetime }, lifetimeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := accessConfig()
			tc.edit(&config)

			issuer, err := accesstoken.NewIssuer(config)

			if issuer != nil || err == nil || err.Error() != tc.want {
				t.Errorf(failure, issuer, err, tc.want)
			}
		})
	}
}

func expectedFields(t *testing.T) map[string][]byte {
	t.Helper()
	claims := javaClaims()
	delete(claims, tokenID)
	fields := make(map[string][]byte, len(claims))
	for field, value := range claims {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		fields[field] = encoded
	}
	return fields
}

func readID(raw json.RawMessage, validID *regexp.Regexp) (string, error) {
	const badFormat = "expected lowercase UUIDv4"
	var id string
	if err := json.Unmarshal(raw, &id); err != nil {
		return empty, err
	}
	if _, err := uuid.Parse(id); err != nil {
		return id, err
	}
	if !validID.MatchString(id) {
		return id, errors.New(badFormat)
	}
	return id, nil
}

func TestShouldIssueJavaAccessClaims(t *testing.T) {
	t.Parallel()
	const (
		count      = 2
		fields     = 7
		pattern    = "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
		badHeader  = "header %v, field count %d"
		badField   = "%s = %s, want %s"
		badID      = "invalid UUIDv4: %q, %v"
		repeatedID = "issued tokens have the same ID"
	)
	config := accessConfig()
	key := bytes.Clone(config.Secret)
	issuer := newIssuer(t, config)
	clear(config.Secret)
	expected := expectedFields(t)
	validID := regexp.MustCompile(pattern)
	var previous string

	for range count {
		token, err := issuer.Issue(accessUserID, accessVersion)
		if err != nil {
			t.Fatal(err)
		}
		header, payload, err := readAccessToken(key, token)
		if err != nil {
			t.Fatal(err)
		}
		if header[algorithm] != hs256 || len(payload) != fields {
			t.Errorf(badHeader, header, len(payload))
		}
		for field, want := range expected {
			if !bytes.Equal(payload[field], want) {
				t.Errorf(badField, field, payload[field], want)
			}
		}
		id, err := readID(payload[tokenID], validID)
		if err != nil {
			t.Errorf(badID, id, err)
		}
		if id == previous {
			t.Error(repeatedID)
		}
		previous = id
	}
	checkOversized(t)
}

func checkOversized(t *testing.T) {
	t.Helper()
	const (
		issuerLength = 3000
		oversized    = "Issue returned %d bytes, %v, want no token and an error"
	)
	large := accessConfig()
	large.Issuer = strings.Repeat(separator, issuerLength)
	token, err := newIssuer(t, large).Issue(accessUserID, accessVersion)
	if token != empty || err == nil {
		t.Errorf(oversized, len(token), err)
	}
}

func TestShouldUseTheSystemClockWhenNowIsNil(t *testing.T) {
	t.Parallel()
	const failure = "iat = %d, want [%d, %d]"
	config := accessConfig()
	config.Now = nil
	issuer := newIssuer(t, config)
	before := time.Now().Unix()

	token, err := issuer.Issue(accessUserID, accessVersion)
	after := time.Now().Unix()
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := readAccessToken(config.Secret, token)
	if err != nil {
		t.Fatal(err)
	}
	var timestamp int64
	if err := json.Unmarshal(payload[issuedAt], &timestamp); err != nil {
		t.Fatal(err)
	}
	if timestamp < before || timestamp > after {
		t.Errorf(failure, timestamp, before, after)
	}
}

func TestShouldAcceptJavaAccessTokens(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		audience any
		cv       int
	}{
		{acceptAudienceArray, []string{accessAudience}, accessVersion},
		{acceptZeroVersion, accessAudience, zeroVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := accessConfig()
			claims := javaClaims()
			claims[audienceField], claims[version] = tc.audience, tc.cv

			issuer := newIssuer(t, config)
			token := signedAccessToken(t, config.Secret, claims)

			got, err := issuer.Parse(token)

			want := accesstoken.Claims{UserID: accessUserID, CredentialVersion: tc.cv}
			if err != nil || got != want {
				t.Errorf(acceptance, got, err, want)
			}
		})
	}
}

type claimCase struct {
	name, reason string
	edit         func(map[string]any)
}

func invalidClaims() []claimCase {
	const (
		missingExpiry  = "missing expiry"
		wrongIssuer    = "wrong issuer"
		wrongAudience  = "wrong audience"
		missingVersion = "missing cv"
		badSubject     = "bad sub"
		malformed      = "malformed"
		other          = "other"
		fraction       = 7.5
		paddingBytes   = 4096
		padding        = "padding"
		oversized      = "should reject oversized signed tokens"
		futureStart    = "should reject tokens before their start time"
		notBefore      = "nbf"
		notYetValid    = "not yet valid"
		nextSecond     = accessStart + 1
	)

	return []claimCase{
		{requireExpiry, missingExpiry, func(c map[string]any) { delete(c, expiry) }},
		{futureStart, notYetValid, func(c map[string]any) { c[notBefore] = nextSecond }},
		{requireIssuer, wrongIssuer, func(c map[string]any) { delete(c, issuerField) }},
		{requireAudience, wrongAudience, func(c map[string]any) { delete(c, audienceField) }},
		{requireVersion, missingVersion, func(c map[string]any) { delete(c, version) }},
		{requireSubject, badSubject, func(c map[string]any) { delete(c, subject) }},
		{rejectWrongIssuer, wrongIssuer, func(c map[string]any) { c[issuerField] = other }},
		{rejectWrongAudience, wrongAudience, func(c map[string]any) { c[audienceField] = other }},
		{rejectFractionalVersion, malformed, func(c map[string]any) { c[version] = fraction }},
		{oversized, malformed, func(c map[string]any) { c[padding] = strings.Repeat(separator, paddingBytes) }},
		{rejectMalformedText, malformed, nil},
	}
}

func checkRefusal(t *testing.T, got accesstoken.Claims, err error, reason string) {
	t.Helper()
	want := invalidPrefix + reason
	if got != (accesstoken.Claims{}) || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != want {
		t.Errorf(refusal, got, err, want)
	}
}

func TestShouldRequireAccessClaims(t *testing.T) {
	t.Parallel()
	const (
		malformedText = "invalid"
	)
	for _, tc := range invalidClaims() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := accessConfig()
			claims := javaClaims()
			token := malformedText
			if tc.edit != nil {
				tc.edit(claims)
				token = signedAccessToken(t, config.Secret, claims)
			}
			issuer := newIssuer(t, config)

			got, err := issuer.Parse(token)

			checkRefusal(t, got, err, tc.reason)
		})
	}
}

func TestShouldRejectInvalidAccessSignatures(t *testing.T) {
	t.Parallel()
	const (
		header       = `{"alg":"HS384"}`
		badSignature = "bad signature"
	)
	config := accessConfig()
	extra := uuid.NewV4()
	config.Secret = append(config.Secret, extra[:]...)
	other := accessConfig()
	issuer := newIssuer(t, config)
	claims := javaClaims()
	input := signingInput(t, header, claims)
	for _, tc := range []struct{ name, token, reason string }{
		{"should reject a different algorithm", sign(t, input, hmac.New(sha512.New384, config.Secret)), wrongAlgorithm},
		{rejectDifferentKey, signedAccessToken(t, other.Secret, claims), badSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := issuer.Parse(tc.token)

			checkRefusal(t, got, err, tc.reason)
		})
	}
}

func TestShouldEnforceAccessExpiry(t *testing.T) {
	t.Parallel()
	const (
		second    = 1
		wantError = invalidPrefix + expired
	)
	config := accessConfig()
	now := int64(accessEnd - second)
	config.Now = func() time.Time { return time.Unix(now, zeroNanos) }
	issuer := newIssuer(t, config)
	token := signedAccessToken(t, config.Secret, javaClaims())

	got, err := issuer.Parse(token)

	want := accesstoken.Claims{UserID: accessUserID, CredentialVersion: accessVersion}
	if err != nil || got != want {
		t.Errorf(acceptance, got, err, want)
	}
	for _, instant := range []int64{accessEnd, accessEnd + second} {
		now = instant
		got, err = issuer.Parse(token)

		if got != (accesstoken.Claims{}) || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != wantError {
			t.Errorf(refusal, got, err, wantError)
		}
	}
}
