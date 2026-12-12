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
	bcryptCost       = 10
	bcryptReadCost   = 14
	bcryptBytes      = 60
	bcryptBodyBytes  = 53
	bcryptAlphabet   = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	originalBytes    = 59
	bcryptLimit      = 72
	argonPrefix      = "$argon2id$"
	phcFormat        = "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s"
	phcFields        = 6
	phcLimit         = 113
	phcSeparator     = "$"
	algorithm        = "argon2id"
	version          = "v=19"
	bcryptA          = "$2a$"
	bcryptB          = "$2b$"
	bcryptY          = "$2y$"
	bcryptOriginal   = "$2$"
	empty            = ""
	decimal          = 10
	costBits         = 32
	threadBits       = 8
	separator        = ","
	memoryLabel      = "m="
	timeLabel        = "t="
	threadsLabel     = "p="
	leadingZero      = "0"
	equal            = 1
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
	h := &Hasher{
		config: config,
		ceiling: argonParams{
			memory:  max(config.Argon2MemoryKiB, readMemoryKiB),
			time:    max(config.Argon2Time, readTime),
			threads: max(config.Argon2Threads, readThreads),
		},
		slots: make(chan struct{}, config.MaxConcurrentHashes),
	}
	dummy, err := h.Hash(context.Background(), empty)
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

func (c Config) params() argonParams {
	return argonParams{memory: c.Argon2MemoryKiB, time: c.Argon2Time, threads: c.Argon2Threads}
}

func (c Config) validate() error {
	if c.MaxConcurrentHashes < 0 {
		return errors.New("password: MaxConcurrentHashes must be nonnegative")
	}
	if c.WriteBcrypt && c.UpgradeBcrypt {
		return errors.New("password: WriteBcrypt and UpgradeBcrypt cannot both be enabled")
	}
	return c.params().validate()
}

func (p argonParams) validate() error {
	if p.time == 0 || p.threads == 0 {
		return ErrHashMalformed
	}
	if p.memory < minLaneKiB*uint32(p.threads) {
		return errors.New("password: Argon2MemoryKiB must be at least 8 times Argon2Threads")
	}
	return nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case h.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() {
	<-h.slots
}

func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return empty, err
	}
	defer h.release()
	if !h.config.WriteBcrypt {
		return h.config.params().encode(password, h.config.OnHashStart)
	}
	input, err := bcryptInput(password)
	if err != nil {
		return empty, err
	}
	if h.config.OnHashStart != nil {
		h.config.OnHashStart()
	}
	stored, err := bcrypt.GenerateFromPassword(input, bcryptCost)
	if err != nil {
		return empty, fmt.Errorf("password: generate bcrypt hash: %w", err)
	}
	return string(stored), nil
}

func (h *Hasher) Verify(ctx context.Context, password, hash string) (Match, error) {
	if err := h.acquire(ctx); err != nil {
		return Match{}, err
	}
	defer h.release()
	switch {
	case strings.HasPrefix(hash, argonPrefix):
		return h.verifyArgon(password, hash)
	case strings.HasPrefix(hash, bcryptA), strings.HasPrefix(hash, bcryptB), strings.HasPrefix(hash, bcryptY), strings.HasPrefix(hash, bcryptOriginal):
		return h.verifyBcrypt(password, hash)
	default:
		return Match{}, ErrHashMalformed
	}
}

func (h *Hasher) VerifyAbsentUser(ctx context.Context, password string) error {
	_, err := h.Verify(ctx, password, h.dummy)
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
	for _, char := range hash[size-bcryptBodyBytes:] {
		if !strings.ContainsRune(bcryptAlphabet, char) {
			return false
		}
	}
	return true
}

func (h *Hasher) verifyBcrypt(password, hash string) (Match, error) {
	if !validBcryptEncoding(hash) {
		return Match{}, ErrHashMalformed
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost > bcryptReadCost {
		return Match{}, ErrHashMalformed
	}
	input := []byte(password[:min(len(password), bcryptLimit)])
	if h.config.OnHashStart != nil {
		h.config.OnHashStart()
	}
	err = bcrypt.CompareHashAndPassword([]byte(hash), input)
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return Match{}, nil
	}
	if err != nil {
		return Match{}, ErrHashMalformed
	}
	if len(password) > bcryptLimit {
		return Match{}, nil
	}
	return Match{Matches: true, NeedsRehash: h.config.UpgradeBcrypt}, nil
}

func (p argonParams) derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, keyBytes)
}

func (p argonParams) encode(password string, onHashStart func()) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return empty, fmt.Errorf("password: read password salt: %w", err)
	}
	if onHashStart != nil {
		onHashStart()
	}
	key := p.derive(password, salt)
	return fmt.Sprintf(phcFormat, argon2.Version, p.memory, p.time, p.threads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func (h *Hasher) verifyArgon(password, hash string) (Match, error) {
	params, salt, key, err := decodePHC(hash, h.ceiling)
	if err != nil {
		return Match{}, err
	}
	if h.config.OnHashStart != nil {
		h.config.OnHashStart()
	}
	derived := params.derive(password, salt)
	matches := subtle.ConstantTimeCompare(derived, key) == equal
	return Match{Matches: matches, NeedsRehash: matches && !h.config.WriteBcrypt && params != h.config.params()}, nil
}

func (p argonParams) exceeds(ceiling argonParams) bool {
	return p.memory > ceiling.memory || p.time > ceiling.time || p.threads > ceiling.threads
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
	fields := strings.Split(hash, phcSeparator)
	if len(fields) != phcFields || fields[startIndex] != empty || fields[algorithmIndex] != algorithm || fields[versionIndex] != version {
		return argonParams{}, nil, nil, ErrHashMalformed
	}
	params, err := parseParams(fields[paramsIndex])
	if err != nil || params.exceeds(ceiling) {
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
	return params, salt, key, nil
}

func parseParams(field string) (argonParams, error) {
	const (
		memoryIndex = iota
		timeIndex
		threadsIndex
		count
	)
	fields := strings.Split(field, separator)
	if len(fields) != count {
		return argonParams{}, ErrHashMalformed
	}
	memory, err := parseCost(fields[memoryIndex], memoryLabel, costBits)
	if err != nil || memory > math.MaxUint32 {
		return argonParams{}, ErrHashMalformed
	}
	iterations, err := parseCost(fields[timeIndex], timeLabel, costBits)
	if err != nil || iterations > math.MaxUint32 {
		return argonParams{}, ErrHashMalformed
	}
	threads, err := parseCost(fields[threadsIndex], threadsLabel, threadBits)
	if err != nil || threads > math.MaxUint8 {
		return argonParams{}, ErrHashMalformed
	}
	params := argonParams{memory: uint32(memory), time: uint32(iterations), threads: uint8(threads)}
	if params.validate() != nil {
		return argonParams{}, ErrHashMalformed
	}
	return params, nil
}

func parseCost(field, label string, width int) (uint64, error) {
	digits, ok := strings.CutPrefix(field, label)
	if !ok || strings.HasPrefix(digits, leadingZero) {
		return 0, ErrHashMalformed
	}
	return strconv.ParseUint(digits, decimal, width)
}

func decodeField(field string, size int) ([]byte, error) {
	encoding := base64.RawStdEncoding.Strict()
	if len(field) != encoding.EncodedLen(size) {
		return nil, ErrHashMalformed
	}
	raw, err := encoding.DecodeString(field)
	if err != nil || len(raw) != size || encoding.EncodeToString(raw) != field {
		return nil, ErrHashMalformed
	}
	return raw, nil
}
