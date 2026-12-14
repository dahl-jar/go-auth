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
	"uuid"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	"github.com/dahl-jar/go-auth/library/access-token/tests/mocks"
)

const (
	requireIssuer   = "should require issuer"
	requireAudience = "should require audience"
	invalidPrefix   = "invalid access token: "
	refusal         = "Parse returned %+v, %v, want zero claims and %q"
	acceptance      = "Parse returned %+v, %v, want %+v and no error"
)

const (
	algorithm     = "alg"
	issuerField   = "iss"
	audienceField = "aud"
	subject       = "sub"
	version       = "cv"
	issuedAt      = "iat"
	expiry        = "exp"
	tokenIDField  = "jti"
)

func signingInput(t *testing.T, header string, claims map[string]any) string {
	t.Helper()
	encodedClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + "." + encode(encodedClaims)
}

func sign(t *testing.T, input string, authenticator hash.Hash) string {
	t.Helper()
	if _, err := authenticator.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(authenticator.Sum(nil))
}

func signedAccessToken(t *testing.T, secret []byte, claims map[string]any) string {
	t.Helper()
	return sign(t, signingInput(t, `{"alg":"HS256"}`, claims), hmac.New(sha256.New, secret))
}

func readAccessToken(secret []byte, token string) (map[string]any, map[string]json.RawMessage, error) {
	const segmentCount = 3
	parts := strings.Split(token, ".")
	if len(parts) != segmentCount {
		return nil, nil, errors.New("expected three segments")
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
	authenticator := hmac.New(sha256.New, secret)
	if _, err := authenticator.Write([]byte(strings.Join(parts[:macIndex], "."))); err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(authenticator.Sum(nil), segments[macIndex]) {
		return nil, nil, errors.New("invalid HMAC-SHA256")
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

func expectedFields(t *testing.T) map[string][]byte {
	t.Helper()
	claims := mocks.JavaClaims()
	delete(claims, tokenIDField)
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

func readTokenID(encodedID json.RawMessage, validTokenID *regexp.Regexp) (string, error) {
	var tokenID string
	if err := json.Unmarshal(encodedID, &tokenID); err != nil {
		return "", err
	}
	if _, err := uuid.Parse(tokenID); err != nil {
		return tokenID, err
	}
	if !validTokenID.MatchString(tokenID) {
		return tokenID, errors.New("expected lowercase UUIDv4")
	}
	return tokenID, nil
}

type claimCase struct {
	name, reason string
	edit         func(map[string]any)
}

func invalidClaims() []claimCase {
	const (
		wrongIssuer   = "wrong issuer"
		wrongAudience = "wrong audience"
		malformed     = "malformed"
		other         = "other"
		paddingBytes  = 4096
		notBefore     = "nbf"
	)

	return []claimCase{
		{"should require expiry", "missing expiry", func(claims map[string]any) { delete(claims, expiry) }},
		{"should reject tokens before their start time", "not yet valid", func(claims map[string]any) { claims[notBefore] = mocks.AccessStart + 1 }},
		{requireIssuer, wrongIssuer, func(claims map[string]any) { delete(claims, issuerField) }},
		{requireAudience, wrongAudience, func(claims map[string]any) { delete(claims, audienceField) }},
		{"should require version", "missing cv", func(claims map[string]any) { delete(claims, version) }},
		{"should require subject", "bad sub", func(claims map[string]any) { delete(claims, subject) }},
		{"should reject wrong issuer", wrongIssuer, func(claims map[string]any) { claims[issuerField] = other }},
		{"should reject wrong audience", wrongAudience, func(claims map[string]any) { claims[audienceField] = other }},
		{"should reject fractional version", malformed, func(claims map[string]any) { claims[version] = 7.5 }},
		{"should reject oversized signed tokens", malformed, func(claims map[string]any) { claims["padding"] = strings.Repeat(".", paddingBytes) }},
		{"should reject malformed text", malformed, nil},
	}
}

func wantRefusal(t *testing.T, claims accesstoken.Claims, err error, reason string) {
	t.Helper()
	want := invalidPrefix + reason
	if claims != (accesstoken.Claims{}) || !errors.Is(err, accesstoken.ErrInvalid) || err.Error() != want {
		t.Errorf(refusal, claims, err, want)
	}
}

func issuerWithClearedSecret(t *testing.T) (*accesstoken.Issuer, []byte) {
	t.Helper()
	config := mocks.AccessConfig()
	secret := bytes.Clone(config.Secret)
	issuer := newIssuer(t, config)
	clear(config.Secret)
	return issuer, secret
}

func wantJavaClaims(t *testing.T, secret []byte, token string, err error) string {
	t.Helper()
	const (
		fields  = 7
		pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
	)

	if err != nil {
		t.Fatal(err)
	}
	header, payload, err := readAccessToken(secret, token)
	if err != nil {
		t.Fatal(err)
	}
	if header[algorithm] != "HS256" || len(payload) != fields {
		t.Errorf("header %v, field count %d", header, len(payload))
	}
	for field, want := range expectedFields(t) {
		if !bytes.Equal(payload[field], want) {
			t.Errorf("%s = %s, want %s", field, payload[field], want)
		}
	}
	tokenID, err := readTokenID(payload[tokenIDField], regexp.MustCompile(pattern))
	if err != nil {
		t.Errorf("invalid UUIDv4: %q, %v", tokenID, err)
	}
	return tokenID
}

func wantIssuedBetween(t *testing.T, secret []byte, token string, before, after int64) {
	t.Helper()
	_, payload, err := readAccessToken(secret, token)
	if err != nil {
		t.Fatal(err)
	}
	var timestamp int64
	if err := json.Unmarshal(payload[issuedAt], &timestamp); err != nil {
		t.Fatal(err)
	}
	if timestamp < before || timestamp > after {
		t.Errorf("iat = %d, want [%d, %d]", timestamp, before, after)
	}
}

func wantClaims(t *testing.T, claims accesstoken.Claims, err error, credentialVersion int) {
	t.Helper()
	want := accesstoken.Claims{UserID: mocks.AccessUserID, CredentialVersion: credentialVersion}
	if err != nil || claims != want {
		t.Errorf(acceptance, claims, err, want)
	}
}

func tokenWithAudience(t *testing.T, audience any, credentialVersion int) (*accesstoken.Issuer, string) {
	t.Helper()
	config := mocks.AccessConfig()
	claims := mocks.JavaClaims()
	claims[audienceField], claims[version] = audience, credentialVersion
	return newIssuer(t, config), signedAccessToken(t, config.Secret, claims)
}

func invalidToken(t *testing.T, edit func(map[string]any)) (*accesstoken.Issuer, string) {
	t.Helper()
	config := mocks.AccessConfig()
	issuer := newIssuer(t, config)
	if edit == nil {
		return issuer, "invalid"
	}
	claims := mocks.JavaClaims()
	edit(claims)
	return issuer, signedAccessToken(t, config.Secret, claims)
}

type signatureCase struct{ name, token, reason string }

func invalidSignatures(t *testing.T) (*accesstoken.Issuer, []signatureCase) {
	t.Helper()
	config := mocks.AccessConfig()
	extraKeyBytes := uuid.NewV4()
	config.Secret = append(config.Secret, extraKeyBytes[:]...)
	otherConfig := mocks.AccessConfig()
	issuer := newIssuer(t, config)
	claims := mocks.JavaClaims()
	input := signingInput(t, `{"alg":"HS384"}`, claims)
	return issuer, []signatureCase{
		{"should reject a different algorithm", sign(t, input, hmac.New(sha512.New384, config.Secret)), "wrong algorithm"},
		{"should reject different key", signedAccessToken(t, otherConfig.Secret, claims), "bad signature"},
	}
}
