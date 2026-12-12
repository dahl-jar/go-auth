package passwordtests

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/dahl-jar/go-auth/library/password"
)

const (
	fastMemory      = 64
	fastTime        = 1
	fastThreads     = 1
	defaultMemory   = 65536
	defaultTime     = 3
	defaultThreads  = 4
	boundaryMemory  = 32
	higherMemory    = 128
	higherTime      = 2
	higherThreads   = 2
	extendedTime    = 7
	saltBytes       = 16
	keyBytes        = 32
	springCost      = 10
	springHeader    = "$2a$10$"
	springPrefix    = "$2a$"
	defaultHeader   = "$argon2id$v=19$m=65536,t=3,p=4$"
	boundaryHeader  = "$argon2id$v=19$m=32,t=1,p=4$"
	fastParams      = "m=64,t=1,p=1"
	accent          = "é"
	accentCount     = 36
	suffix          = "x"
	empty           = ""
	separator       = "$"
	singleSlot      = 1
	twoSlots        = 2
	defaultCapacity = 0
	invalidCapacity = -1
)

var fastConfig = password.Config{Argon2MemoryKiB: fastMemory, Argon2Time: fastTime, Argon2Threads: fastThreads}

func phrase() string {
	const first, second = "green", "field"
	return strings.Join([]string{first, second}, empty)
}

func newHasher(t *testing.T, config password.Config) *password.Hasher {
	t.Helper()
	h, err := password.NewHasher(config)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func hash(t *testing.T, h *password.Hasher, input string) string {
	t.Helper()
	stored, err := h.Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func verify(t *testing.T, h *password.Hasher, input, stored string, want password.Match, wantErr error) {
	t.Helper()
	got, err := h.Verify(t.Context(), input, stored)
	if got != want || !errors.Is(err, wantErr) {
		t.Errorf("Verify = %+v, %v, want %+v, %v", got, err, want, wantErr)
	}
}

func salt(t *testing.T, stored, input string) []byte {
	t.Helper()
	tail, ok := strings.CutPrefix(stored, defaultHeader)
	if !ok {
		t.Fatalf("missing header %q", defaultHeader)
	}
	left, right, ok := strings.Cut(tail, separator)
	if !ok {
		t.Fatal("missing key")
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(left)
	if err != nil || len(raw) != saltBytes {
		t.Fatalf("salt length = %d, error = %v", len(raw), err)
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(right)
	if err != nil || !bytes.Equal(key, argon2.IDKey([]byte(input), raw, defaultTime, defaultMemory, defaultThreads, keyBytes)) {
		t.Errorf("incorrect derived key, error = %v", err)
	}
	return raw
}

func TestShouldWriteArgonByDefault(t *testing.T) {
	h := newHasher(t, password.Config{})
	input := strings.Repeat(accent, accentCount) + suffix
	first := salt(t, hash(t, h, input), input)
	second := salt(t, hash(t, h, input), input)
	if bytes.Equal(first, second) {
		t.Error("Hash reused a salt")
	}
}

func TestShouldVerifyArgonPasswords(t *testing.T) {
	t.Parallel()
	h := newHasher(t, fastConfig)
	input := phrase()
	stored := hash(t, h, input)
	verify(t, h, input, stored, password.Match{Matches: true}, nil)
	verify(t, h, input+suffix, stored, password.Match{}, nil)
}

func TestShouldRequestReplacementForChangedCosts(t *testing.T) {
	t.Parallel()
	input := phrase()
	stored := hash(t, newHasher(t, fastConfig), input)
	memory, iterations, threads := fastConfig, fastConfig, fastConfig
	memory.Argon2MemoryKiB = higherMemory
	writer := memory
	writer.WriteBcrypt = true
	verify(t, newHasher(t, writer), input, stored, password.Match{Matches: true}, nil)
	iterations.Argon2Time = higherTime
	threads.Argon2Threads = higherThreads
	for _, tc := range []struct {
		name   string
		config password.Config
	}{
		{"should replace changed memory", memory}, {"should replace changed time", iterations}, {"should replace changed threads", threads},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHasher(t, tc.config)
			verify(t, h, input, stored, password.Match{Matches: true, NeedsRehash: true}, nil)
			verify(t, h, input+suffix, stored, password.Match{}, nil)
		})
	}
}

func TestShouldVerifySpringPasswords(t *testing.T) {
	t.Parallel()
	input := phrase()
	raw, err := bcrypt.GenerateFromPassword([]byte(input), springCost)
	if err != nil || !strings.HasPrefix(string(raw), springHeader) {
		t.Fatalf("expected Spring header %q, error = %v", springHeader, err)
	}
	upgrade := fastConfig
	upgrade.UpgradeBcrypt = true
	keep, replace := newHasher(t, fastConfig), newHasher(t, upgrade)
	const minorB, minorY, original = "$2b$", "$2y$", "$2$"
	for _, prefix := range []string{springPrefix, minorB, minorY, original} {
		t.Run("should verify "+prefix, func(t *testing.T) {
			t.Parallel()
			stored := prefix + strings.TrimPrefix(string(raw), springPrefix)
			verify(t, keep, input, stored, password.Match{Matches: true}, nil)
			verify(t, replace, input, stored, password.Match{Matches: true, NeedsRehash: true}, nil)
			verify(t, keep, input+suffix, stored, password.Match{}, nil)
			verify(t, replace, input+suffix, stored, password.Match{}, nil)
		})
	}
}

func TestShouldWriteBcryptAtCostTen(t *testing.T) {
	t.Parallel()
	config := fastConfig
	config.WriteBcrypt = true
	h := newHasher(t, config)
	input := strings.Repeat(accent, accentCount)
	stored := hash(t, h, input)
	cost, err := bcrypt.Cost([]byte(stored))
	if err != nil || cost != springCost || !strings.HasPrefix(stored, springHeader) {
		t.Errorf("expected %q, cost = %d, error = %v", springHeader, cost, err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(stored), []byte(input)); err != nil {
		t.Error(err)
	}
	verify(t, h, input, stored, password.Match{Matches: true}, nil)
}

func TestShouldRejectLongBcryptPasswords(t *testing.T) {
	t.Parallel()
	config := fastConfig
	config.WriteBcrypt = true
	h := newHasher(t, config)
	prefix := strings.Repeat(accent, accentCount)
	input := prefix + suffix
	got, err := h.Hash(t.Context(), input)
	if got != empty || !errors.Is(err, password.ErrTooLong) {
		t.Errorf("oversized bcrypt write: empty = %t, error = %v", got == empty, err)
	}
	verify(t, h, input, hash(t, h, prefix), password.Match{}, nil)
	verify(t, h, input, springPrefix, password.Match{}, password.ErrHashMalformed)
	if err := h.VerifyAbsentUser(t.Context(), input); err != nil {
		t.Error(err)
	}
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	t.Parallel()
	slots, memory, flags := fastConfig, fastConfig, fastConfig
	slots.MaxConcurrentHashes = invalidCapacity
	memory.Argon2MemoryKiB = boundaryMemory - 1
	memory.Argon2Threads = defaultThreads
	flags.WriteBcrypt, flags.UpgradeBcrypt = true, true
	for _, tc := range []struct {
		name   string
		config password.Config
		want   string
	}{
		{"should reject negative capacity", slots, "password: MaxConcurrentHashes must be nonnegative"},
		{"should reject insufficient memory", memory, "password: Argon2MemoryKiB must be at least 8 times Argon2Threads"},
		{"should reject conflicting flags", flags, "password: WriteBcrypt and UpgradeBcrypt cannot both be enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, err := password.NewHasher(tc.config)
			if h != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewHasher returned hasher = %t, error = %v, want nil and %q", h != nil, err, tc.want)
			}
		})
	}
}

func TestShouldAcceptBoundaryCosts(t *testing.T) {
	t.Parallel()
	config := fastConfig
	config.Argon2MemoryKiB, config.Argon2Threads = boundaryMemory, defaultThreads
	h := newHasher(t, config)
	input := phrase()
	stored := hash(t, h, input)
	if !strings.HasPrefix(stored, boundaryHeader) {
		t.Errorf("missing header %q", boundaryHeader)
	}
	verify(t, h, input, stored, password.Match{Matches: true}, nil)
}

func bcryptHash(t *testing.T, input string) string {
	t.Helper()
	const ceiling = 14
	raw, err := bcrypt.GenerateFromPassword([]byte(input), ceiling)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func rejectBcrypt(t *testing.T, input, stored string) {
	t.Helper()
	var starts int
	config := fastConfig
	config.OnHashStart = func() { starts++ }
	h := newHasher(t, config)
	starts = 0
	verify(t, h, input, stored, password.Match{}, password.ErrHashMalformed)
	if starts != 0 {
		t.Errorf("malformed hash starts = %d, want 0", starts)
	}
}

func TestShouldRefuseMalformedHashes(t *testing.T) {
	t.Parallel()
	h := newHasher(t, fastConfig)
	input := phrase()
	stored := hash(t, h, input)
	encoded := bcryptHash(t, input)
	const invalid = "!"
	t.Run("should reject an extra bcrypt byte", func(t *testing.T) {
		rejectBcrypt(t, input, encoded+suffix)
	})
	t.Run("should reject an invalid bcrypt salt", func(t *testing.T) {
		rejectBcrypt(t, input, springHeader+invalid+encoded[len(springHeader)+1:])
	})
	t.Run("should reject an invalid bcrypt checksum", func(t *testing.T) {
		rejectBcrypt(t, input, encoded[:len(encoded)-1]+invalid)
	})
	const version, oldVersion = "v=19", "v=16"
	const badBits = "B"
	const saltIndex, keyIndex = 4, 5
	fields := strings.Split(stored, separator)
	raw, key := fields[saltIndex], fields[keyIndex]
	params := func(value string) string { return strings.Replace(stored, fastParams, value, 1) }
	for _, tc := range []struct{ name, stored string }{
		{"should reject unknown algorithm", input},
		{"should reject short bcrypt", springPrefix},
		{"should reject extra field", stored + separator},
		{"should reject old version", strings.Replace(stored, version, oldVersion, 1)},
		{"should reject swapped labels", params("t=1,m=64,p=1")},
		{"should reject repeated labels", params("m=64,t=1,t=1")},
		{"should reject signed memory", params("m=+64,t=1,p=1")},
		{"should reject padded threads", params("m=64,t=1,p=01")},
		{"should reject memory overflow", params("m=4294967296,t=1,p=1")},
		{"should reject thread overflow", params("m=64,t=1,p=256")},
		{"should reject insufficient memory", params("m=7,t=1,p=1")},
		{"should reject noncanonical key", stored[:len(stored)-1] + badBits},
		{"should reject short salt", strings.Replace(stored, raw, raw[:len(raw)-2], 1)},
		{"should reject short key", strings.TrimSuffix(stored, key) + key[:len(key)-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verify(t, h, input, tc.stored, password.Match{}, password.ErrHashMalformed)
		})
	}
}

func TestShouldRejectExcessiveStoredCosts(t *testing.T) {
	t.Parallel()
	h := newHasher(t, fastConfig)
	input := phrase()
	stored := hash(t, h, input)
	for _, tc := range []struct{ name, params string }{
		{"should reject excessive memory", "m=131073,t=1,p=1"},
		{"should reject excessive time", "m=64,t=7,p=1"},
		{"should reject excessive threads", "m=128,t=1,p=9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verify(t, h, input, strings.Replace(stored, fastParams, tc.params, 1), password.Match{}, password.ErrHashMalformed)
		})
	}
	t.Run("should accept bcrypt through its cost ceiling", func(t *testing.T) {
		const allowed, excessive = "$2a$14$", "$2a$15$"
		encoded := bcryptHash(t, input)
		rejectBcrypt(t, input, strings.ReplaceAll(encoded, allowed, excessive))
		verify(t, h, input, encoded, password.Match{Matches: true}, nil)
	})
	const memoryCeiling, threadCeiling = 131072, 8
	for _, tc := range []struct {
		name    string
		memory  uint32
		threads uint8
	}{
		{"should verify at the memory ceiling", memoryCeiling, fastThreads},
		{"should verify at the thread ceiling", fastMemory, threadCeiling},
	} {
		t.Run(tc.name, func(t *testing.T) {
			salt := make([]byte, saltBytes)
			key := argon2.IDKey([]byte(input), salt, fastTime, tc.memory, tc.threads, keyBytes)
			const format = "$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s"
			encoded := fmt.Sprintf(format, tc.memory, fastTime, tc.threads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
			verify(t, h, input, encoded, password.Match{Matches: true, NeedsRehash: true}, nil)
		})
	}
	config := fastConfig
	config.Argon2Time = extendedTime
	extended := newHasher(t, config)
	own := hash(t, extended, input)
	const allowed, excessive = "t=7", "t=8"
	verify(t, extended, input, own, password.Match{Matches: true}, nil)
	verify(t, extended, input, strings.Replace(own, allowed, excessive, 1), password.Match{}, password.ErrHashMalformed)
}

func TestShouldCompareAbsentUsers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		bcrypt bool
	}{
		{"should compare with Argon2id", false}, {"should compare with bcrypt", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			starts := 0
			config := fastConfig
			config.WriteBcrypt = tc.bcrypt
			config.OnHashStart = func() { starts++ }
			h := newHasher(t, config)
			for _, input := range []string{phrase(), empty} {
				before := starts
				if err := h.VerifyAbsentUser(t.Context(), input); err != nil || starts != before+1 {
					t.Errorf("absent user starts = %d, error = %v", starts-before, err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			before := starts
			if err := h.VerifyAbsentUser(ctx, phrase()); !errors.Is(err, context.Canceled) || starts != before {
				t.Errorf("canceled starts = %d, error = %v", starts-before, err)
			}
		})
	}
}

type barrier struct {
	h       *password.Hasher
	starts  atomic.Int32
	resume  chan struct{}
	holders chan error
	stored  string
}

func hold(t *testing.T, capacity, slots int) *barrier {
	t.Helper()
	b := &barrier{holders: make(chan error, slots)}
	config := fastConfig
	config.MaxConcurrentHashes = capacity
	config.OnHashStart = func() {
		if b.resume != nil {
			b.starts.Add(1)
			<-b.resume
		}
	}
	b.h = newHasher(t, config)
	b.stored = hash(t, b.h, phrase())
	b.resume = make(chan struct{})
	for range slots {
		go func() {
			_, err := b.h.Hash(t.Context(), phrase())
			b.holders <- err
		}()
	}
	synctest.Wait()
	if int(b.starts.Load()) != slots || len(b.holders) != 0 {
		t.Errorf("holders started = %d, returned = %d", b.starts.Load(), len(b.holders))
	}
	return b
}

func (b *barrier) cancelWaiters(t *testing.T, operations ...func(context.Context) error) {
	t.Helper()
	results := make(chan error, len(operations))
	var cancels []context.CancelFunc
	before := b.starts.Load()
	for _, operation := range operations {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancels = append(cancels, cancel)
		go func() { results <- operation(ctx) }()
	}
	synctest.Wait()
	if b.starts.Load() != before || len(results) != 0 {
		t.Errorf("waiting starts = %d, returned = %d", b.starts.Load()-before, len(results))
	}
	for _, cancel := range cancels {
		cancel()
	}
	synctest.Wait()
	returned := len(results)
	if returned != len(operations) || b.starts.Load() != before {
		t.Errorf("canceled before release = %d, starts = %d", returned, b.starts.Load()-before)
	}
	for range returned {
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Errorf("waiter error = %v, want cancellation", err)
		}
	}
	b.release(t)
	for range len(operations) - returned {
		<-results
	}
}

func (b *barrier) release(t *testing.T) {
	t.Helper()
	close(b.resume)
	for range cap(b.holders) {
		if err := <-b.holders; err != nil {
			t.Error(err)
		}
	}
}

func (b *barrier) write(ctx context.Context) error {
	_, err := b.h.Hash(ctx, phrase())
	return err
}

func TestShouldRespectHashCapacity(t *testing.T) {
	for _, tc := range []struct {
		name            string
		capacity, slots int
	}{
		{"should default to one slot", defaultCapacity, singleSlot}, {"should allow two slots", twoSlots, twoSlots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := hold(t, tc.capacity, tc.slots)
				b.cancelWaiters(t, b.write, func(ctx context.Context) error {
					_, err := b.h.Verify(ctx, phrase(), b.stored)
					return err
				}, func(ctx context.Context) error { return b.h.VerifyAbsentUser(ctx, phrase()) })
				before := b.starts.Load()
				stored := hash(t, b.h, phrase())
				if b.starts.Load() != before+1 {
					t.Errorf("reuse starts = %d", b.starts.Load()-before)
				}
				verify(t, b.h, phrase(), stored, password.Match{Matches: true}, nil)
			})
		})
	}
}

func TestShouldReleaseHashSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHasher(t, fastConfig)
		input := phrase()
		stored := hash(t, h, input)
		verify(t, h, input+suffix, stored, password.Match{}, nil)
		verify(t, h, input, springPrefix, password.Match{}, password.ErrHashMalformed)
		verify(t, h, input, stored, password.Match{Matches: true}, nil)
	})
}

func TestShouldRejectCanceledHashRequests(t *testing.T) {
	t.Parallel()
	const attempts = 32
	var starts int
	config := fastConfig
	config.OnHashStart = func() { starts++ }
	h := newHasher(t, config)
	input := phrase()
	stored := hash(t, h, input)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	starts = 0
	for range attempts {
		if got, err := h.Hash(ctx, input); got != empty || !errors.Is(err, context.Canceled) {
			t.Errorf("canceled Hash: empty = %t, error = %v", got == empty, err)
		}
		if got, err := h.Verify(ctx, input, stored); got != (password.Match{}) || !errors.Is(err, context.Canceled) {
			t.Errorf("canceled Verify = %+v, %v", got, err)
		}
	}
	if starts != 0 {
		t.Errorf("canceled hash starts = %d, want 0", starts)
	}
}
