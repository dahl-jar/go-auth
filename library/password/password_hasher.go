package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultMemoryKiB = 65536
	defaultTime      = 3
	defaultThreads   = 4
	minLaneKiB       = 8
	defaultSlots     = 1
	readMemoryKiB    = 131072
	readTime         = 6
	readThreads      = 8
	saltBytes        = 16
	keyBytes         = 32
)

const (
	bcryptCost      = 10
	bcryptReadCost  = 14
	bcryptBytes     = 60
	bcryptBodyBytes = 53
	bcryptAlphabet  = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	originalBytes   = 59
	bcryptLimit     = 72
	bcryptA         = "$2a$"
	bcryptB         = "$2b$"
	bcryptY         = "$2y$"
	bcryptOriginal  = "$2$"
)

const (
	argonPrefix = "$argon2id$"
	phcFormat   = "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s"
	phcFields   = 6
	phcLimit    = 113
	algorithm   = "argon2id"
	version     = "v=19"
)

var (
	ErrTooLong       = errors.New("password: bcrypt password exceeds 72 bytes")
	ErrHashMalformed = errors.New("password: malformed password hash")
)

type Config struct {
	Argon2MemoryKiB     uint32
	Argon2Time          uint32
	Argon2Threads       uint8
	WriteBcrypt         bool
	UpgradeBcrypt       bool
	MaxConcurrentHashes int
	OnHashStart         func()
}

type Match struct {
	Matches     bool
	NeedsRehash bool
}

type Hasher struct {
	config  Config
	ceiling argonParams
	slots   chan struct{}
	dummy   string
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func NewHasher(config Config) (*Hasher, error) {
	if config.Argon2MemoryKiB == 0 {
		config.Argon2MemoryKiB = defaultMemoryKiB
	}
	if config.Argon2Time == 0 {
		config.Argon2Time = defaultTime
	}
	if config.Argon2Threads == 0 {
		config.Argon2Threads = defaultThreads
	}
	if config.MaxConcurrentHashes == 0 {
		config.MaxConcurrentHashes = defaultSlots
	}
	if err := config.validate(); err != nil {
		return nil, err
	}
	hasher := &Hasher{
		config: config,
		ceiling: argonParams{
			memory:  max(config.Argon2MemoryKiB, readMemoryKiB),
			time:    max(config.Argon2Time, readTime),
			threads: max(config.Argon2Threads, readThreads),
		},
		slots: make(chan struct{}, config.MaxConcurrentHashes),
	}
	dummyHash, err := hasher.Hash(context.Background(), "")
	if err != nil {
		return nil, err
	}
	hasher.dummy = dummyHash
	return hasher, nil
}

func (config Config) params() argonParams {
	return argonParams{memory: config.Argon2MemoryKiB, time: config.Argon2Time, threads: config.Argon2Threads}
}

func (config Config) validate() error {
	if config.MaxConcurrentHashes < 0 {
		return errors.New("password: MaxConcurrentHashes must be nonnegative")
	}
	if config.WriteBcrypt && config.UpgradeBcrypt {
		return errors.New("password: WriteBcrypt and UpgradeBcrypt cannot both be enabled")
	}
	return config.params().validate()
}

func (parameters argonParams) validate() error {
	if parameters.time == 0 || parameters.threads == 0 {
		return ErrHashMalformed
	}
	if parameters.memory < minLaneKiB*uint32(parameters.threads) {
		return errors.New("password: Argon2MemoryKiB must be at least 8 times Argon2Threads")
	}
	return nil
}

func (hasher *Hasher) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case hasher.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (hasher *Hasher) release() {
	<-hasher.slots
}

func (hasher *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := hasher.acquire(ctx); err != nil {
		return "", err
	}
	defer hasher.release()
	if !hasher.config.WriteBcrypt {
		return hasher.config.params().encode(password, hasher.config.OnHashStart)
	}
	passwordBytes, err := bcryptInput(password)
	if err != nil {
		return "", err
	}
	if hasher.config.OnHashStart != nil {
		hasher.config.OnHashStart()
	}
	storedHash, err := bcrypt.GenerateFromPassword(passwordBytes, bcryptCost)
	if err != nil {
		return "", fmt.Errorf("password: generate bcrypt hash: %w", err)
	}
	return string(storedHash), nil
}

func (hasher *Hasher) Verify(ctx context.Context, password, hash string) (Match, error) {
	if err := hasher.acquire(ctx); err != nil {
		return Match{}, err
	}
	defer hasher.release()
	switch {
	case strings.HasPrefix(hash, argonPrefix):
		return hasher.verifyArgon(password, hash)
	case strings.HasPrefix(hash, bcryptA), strings.HasPrefix(hash, bcryptB), strings.HasPrefix(hash, bcryptY), strings.HasPrefix(hash, bcryptOriginal):
		return hasher.verifyBcrypt(password, hash)
	default:
		return Match{}, ErrHashMalformed
	}
}

func (hasher *Hasher) VerifyAbsentUser(ctx context.Context, password string) error {
	_, err := hasher.Verify(ctx, password, hasher.dummy)
	return err
}

func bcryptInput(password string) ([]byte, error) {
	if len(password) > bcryptLimit {
		return nil, ErrTooLong
	}
	return []byte(password), nil
}

func validBcryptEncoding(hash string) bool {
	size := bcryptBytes
	if strings.HasPrefix(hash, bcryptOriginal) {
		size = originalBytes
	}
	if len(hash) != size {
		return false
	}
	for _, character := range hash[size-bcryptBodyBytes:] {
		if !strings.ContainsRune(bcryptAlphabet, character) {
			return false
		}
	}
	return true
}

func (hasher *Hasher) verifyBcrypt(password, hash string) (Match, error) {
	if !validBcryptEncoding(hash) {
		return Match{}, ErrHashMalformed
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost > bcryptReadCost {
		return Match{}, ErrHashMalformed
	}
	passwordBytes := []byte(password[:min(len(password), bcryptLimit)])
	if hasher.config.OnHashStart != nil {
		hasher.config.OnHashStart()
	}
	err = bcrypt.CompareHashAndPassword([]byte(hash), passwordBytes)
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return Match{}, nil
	}
	if err != nil {
		return Match{}, ErrHashMalformed
	}
	if len(password) > bcryptLimit {
		return Match{}, nil
	}
	return Match{Matches: true, NeedsRehash: hasher.config.UpgradeBcrypt}, nil
}

func (parameters argonParams) derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, parameters.time, parameters.memory, parameters.threads, keyBytes)
}

func (parameters argonParams) encode(password string, onHashStart func()) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: read password salt: %w", err)
	}
	if onHashStart != nil {
		onHashStart()
	}
	key := parameters.derive(password, salt)
	return fmt.Sprintf(phcFormat, argon2.Version, parameters.memory, parameters.time, parameters.threads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func (hasher *Hasher) verifyArgon(password, hash string) (Match, error) {
	parameters, salt, key, err := decodePHC(hash, hasher.ceiling)
	if err != nil {
		return Match{}, err
	}
	if hasher.config.OnHashStart != nil {
		hasher.config.OnHashStart()
	}
	derivedKey := parameters.derive(password, salt)
	matches := subtle.ConstantTimeCompare(derivedKey, key) == 1
	return Match{Matches: matches, NeedsRehash: matches && !hasher.config.WriteBcrypt && parameters != hasher.config.params()}, nil
}

func (parameters argonParams) exceeds(ceiling argonParams) bool {
	return parameters.memory > ceiling.memory || parameters.time > ceiling.time || parameters.threads > ceiling.threads
}

func decodePHC(hash string, ceiling argonParams) (argonParams, []byte, []byte, error) {
	const (
		startIndex = iota
		algorithmIndex
		versionIndex
		paramsIndex
		saltIndex
		keyIndex
	)
	if len(hash) > phcLimit {
		return argonParams{}, nil, nil, ErrHashMalformed
	}
	fields := strings.Split(hash, "$")
	if len(fields) != phcFields || fields[startIndex] != "" || fields[algorithmIndex] != algorithm || fields[versionIndex] != version {
		return argonParams{}, nil, nil, ErrHashMalformed
	}
	parameters, err := parseParams(fields[paramsIndex])
	if err != nil || parameters.exceeds(ceiling) {
		return argonParams{}, nil, nil, ErrHashMalformed
	}
	salt, err := decodeField(fields[saltIndex], saltBytes)
	if err != nil {
		return argonParams{}, nil, nil, err
	}
	key, err := decodeField(fields[keyIndex], keyBytes)
	if err != nil {
		return argonParams{}, nil, nil, err
	}
	return parameters, salt, key, nil
}

func parseParams(field string) (argonParams, error) {
	const (
		memoryIndex = iota
		timeIndex
		threadsIndex
		count
	)
	fields := strings.Split(field, ",")
	if len(fields) != count {
		return argonParams{}, ErrHashMalformed
	}
	memory, err := parseCost(fields[memoryIndex], "m=", 32)
	if err != nil || memory > math.MaxUint32 {
		return argonParams{}, ErrHashMalformed
	}
	iterations, err := parseCost(fields[timeIndex], "t=", 32)
	if err != nil || iterations > math.MaxUint32 {
		return argonParams{}, ErrHashMalformed
	}
	threads, err := parseCost(fields[threadsIndex], "p=", 8)
	if err != nil || threads > math.MaxUint8 {
		return argonParams{}, ErrHashMalformed
	}
	parameters := argonParams{memory: uint32(memory), time: uint32(iterations), threads: uint8(threads)}
	if parameters.validate() != nil {
		return argonParams{}, ErrHashMalformed
	}
	return parameters, nil
}

func parseCost(field, label string, width int) (uint64, error) {
	digits, ok := strings.CutPrefix(field, label)
	if !ok || strings.HasPrefix(digits, "0") {
		return 0, ErrHashMalformed
	}
	return strconv.ParseUint(digits, 10, width)
}

func decodeField(field string, size int) ([]byte, error) {
	encoding := base64.RawStdEncoding.Strict()
	if len(field) != encoding.EncodedLen(size) {
		return nil, ErrHashMalformed
	}
	decoded, err := encoding.DecodeString(field)
	if err != nil || len(decoded) != size || encoding.EncodeToString(decoded) != field {
		return nil, ErrHashMalformed
	}
	return decoded, nil
}
