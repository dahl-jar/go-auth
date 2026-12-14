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
	"github.com/dahl-jar/go-auth/library/password/tests/mocks"
)

const (
	fastMemory     = 64
	fastTime       = 1
	fastThreads    = 1
	defaultMemory  = 65536
	defaultTime    = 3
	defaultThreads = 4
	boundaryMemory = 32
	higherMemory   = 128
	higherTime     = 2
	higherThreads  = 2
	extendedTime   = 7
	saltBytes      = 16
	keyBytes       = 32
)

const (
	springCost     = 10
	springHeader   = "$2a$10$"
	springPrefix   = "$2a$"
	defaultHeader  = "$argon2id$v=19$m=65536,t=3,p=4$"
	boundaryHeader = "$argon2id$v=19$m=32,t=1,p=4$"
	fastParameters = "m=64,t=1,p=1"
)

var fastConfig = password.Config{Argon2MemoryKiB: fastMemory, Argon2Time: fastTime, Argon2Threads: fastThreads}

func newHasher(t *testing.T, config password.Config) *password.Hasher {
	t.Helper()
	hasher, err := password.NewHasher(config)
	if err != nil {
		t.Fatal(err)
	}
	return hasher
}

func storedHash(t *testing.T, hasher *password.Hasher, input string) string {
	t.Helper()
	stored, err := hasher.Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantVerification(t *testing.T, match password.Match, err error, expected password.Match, expectedError error) {
	t.Helper()
	if match != expected || !errors.Is(err, expectedError) {
		t.Errorf("Verify = %+v, %v, want %+v, %v", match, err, expected, expectedError)
	}
}

func wantRejectedHash(t *testing.T, stored string, err, expected error) {
	t.Helper()
	if stored != "" || !errors.Is(err, expected) {
		t.Errorf("Hash: empty = %t, error = %v, want empty and %v", stored == "", err, expected)
	}
}

func wantDefaultHash(t *testing.T, stored, input string) []byte {
	t.Helper()
	tail, ok := strings.CutPrefix(stored, defaultHeader)
	if !ok {
		t.Fatalf("missing header %q", defaultHeader)
	}
	encodedSalt, encodedKey, ok := strings.Cut(tail, "$")
	if !ok {
		t.Fatal("missing key")
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(encodedSalt)
	if err != nil || len(salt) != saltBytes {
		t.Fatalf("salt length = %d, error = %v", len(salt), err)
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(encodedKey)
	if err != nil || !bytes.Equal(key, argon2.IDKey([]byte(input), salt, defaultTime, defaultMemory, defaultThreads, keyBytes)) {
		t.Errorf("incorrect derived key, error = %v", err)
	}
	return salt
}

func bcryptWriter(t *testing.T) *password.Hasher {
	t.Helper()
	config := fastConfig
	config.WriteBcrypt = true
	return newHasher(t, config)
}

func springBody(t *testing.T, input string) string {
	t.Helper()
	encoded, err := bcrypt.GenerateFromPassword([]byte(input), springCost)
	if err != nil || !strings.HasPrefix(string(encoded), springHeader) {
		t.Fatalf("expected Spring header %q, error = %v", springHeader, err)
	}

	return strings.TrimPrefix(string(encoded), springPrefix)
}

func wantSpringHash(t *testing.T, stored, input string) {
	t.Helper()
	cost, err := bcrypt.Cost([]byte(stored))
	if err != nil || cost != springCost || !strings.HasPrefix(stored, springHeader) {
		t.Errorf("expected %q, cost = %d, error = %v", springHeader, cost, err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(stored), []byte(input)); err != nil {
		t.Error(err)
	}
}

func boundaryHasher(t *testing.T) *password.Hasher {
	t.Helper()
	config := fastConfig
	config.Argon2MemoryKiB, config.Argon2Threads = boundaryMemory, defaultThreads
	return newHasher(t, config)
}

func bcryptHash(t *testing.T, input string) string {
	t.Helper()
	const ceiling = 14
	encoded, err := bcrypt.GenerateFromPassword([]byte(input), ceiling)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

type hashCounter struct {
	hasher *password.Hasher
	starts int
}

func countingHasher(t *testing.T, config password.Config) *hashCounter {
	t.Helper()
	counter := new(hashCounter)
	config.OnHashStart = func() { counter.starts++ }
	counter.hasher = newHasher(t, config)
	counter.starts = 0
	return counter
}

func (counter *hashCounter) wantStarts(t *testing.T, expected int) {
	t.Helper()
	if counter.starts != expected {
		t.Errorf("hash starts = %d, want %d", counter.starts, expected)
	}
}

func canceledContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func ceilingHash(input string, memory uint32, threads uint8) string {
	salt := make([]byte, saltBytes)
	key := argon2.IDKey([]byte(input), salt, fastTime, memory, threads, keyBytes)
	const format = "$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s"
	return fmt.Sprintf(format, memory, fastTime, threads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

type malformedHash struct{ name, stored string }

func malformedHashes(input, stored string) []malformedHash {
	const saltIndex, keyIndex = 4, 5
	fields := strings.Split(stored, "$")
	salt, key := fields[saltIndex], fields[keyIndex]
	withParameters := func(value string) string { return strings.Replace(stored, fastParameters, value, 1) }
	return []malformedHash{
		{"should reject unknown algorithm", input},
		{"should reject short bcrypt", springPrefix},
		{"should reject extra field", stored + "$"},
		{"should reject old version", strings.Replace(stored, "v=19", "v=16", 1)},
		{"should reject swapped labels", withParameters("t=1,m=64,p=1")},
		{"should reject repeated labels", withParameters("m=64,t=1,t=1")},
		{"should reject signed memory", withParameters("m=+64,t=1,p=1")},
		{"should reject padded threads", withParameters("m=64,t=1,p=01")},
		{"should reject memory overflow", withParameters("m=4294967296,t=1,p=1")},
		{"should reject thread overflow", withParameters("m=64,t=1,p=256")},
		{"should reject insufficient memory", withParameters("m=7,t=1,p=1")},
		{"should reject noncanonical key", stored[:len(stored)-1] + "B"},
		{"should reject short salt", strings.Replace(stored, salt, salt[:len(salt)-2], 1)},
		{"should reject short key", strings.TrimSuffix(stored, key) + key[:len(key)-1]},
	}
}

func changedCosts() map[string]password.Config {
	memory, iterations, threads := fastConfig, fastConfig, fastConfig
	memory.Argon2MemoryKiB = higherMemory
	iterations.Argon2Time = higherTime
	threads.Argon2Threads = higherThreads
	return map[string]password.Config{
		"should replace changed memory":  memory,
		"should replace changed time":    iterations,
		"should replace changed threads": threads,
	}
}

type hashBarrier struct {
	hasher  *password.Hasher
	starts  atomic.Int32
	resume  chan struct{}
	holders chan error
	stored  string
}

func newHashBarrier(t *testing.T, capacity, slots int) *hashBarrier {
	t.Helper()
	barrier := &hashBarrier{holders: make(chan error, slots)}
	config := fastConfig
	config.MaxConcurrentHashes = capacity
	config.OnHashStart = func() {
		if barrier.resume != nil {
			barrier.starts.Add(1)
			<-barrier.resume
		}
	}
	barrier.hasher = newHasher(t, config)
	barrier.stored = storedHash(t, barrier.hasher, mocks.Phrase())
	barrier.resume = make(chan struct{})
	return barrier
}

func (barrier *hashBarrier) wantHoldersBlocked(t *testing.T, slots int) {
	t.Helper()
	if int(barrier.starts.Load()) != slots || len(barrier.holders) != 0 {
		t.Errorf("holders started = %d, returned = %d", barrier.starts.Load(), len(barrier.holders))
	}
}

type waiterState struct {
	waitingStarts   int32
	waitingReturns  int
	canceledStarts  int32
	canceledReturns int
	results         chan error
}

func (barrier *hashBarrier) cancelWaiters(t *testing.T, operations ...func(context.Context) error) waiterState {
	t.Helper()
	results := make(chan error, len(operations))
	var cancels []context.CancelFunc
	before := barrier.starts.Load()
	for _, operation := range operations {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancels = append(cancels, cancel)
		go func() { results <- operation(ctx) }()
	}
	synctest.Wait()

	state := waiterState{waitingStarts: barrier.starts.Load() - before, waitingReturns: len(results), results: results}
	for _, cancel := range cancels {
		cancel()
	}
	synctest.Wait()
	state.canceledReturns = len(results)
	state.canceledStarts = barrier.starts.Load() - before
	return state
}

func (state waiterState) wantCanceled(t *testing.T) {
	t.Helper()
	if state.waitingStarts != 0 || state.waitingReturns != 0 {
		t.Errorf("waiting starts = %d, returned = %d", state.waitingStarts, state.waitingReturns)
	}
	if state.canceledReturns != cap(state.results) || state.canceledStarts != 0 {
		t.Errorf("canceled before release = %d, starts = %d", state.canceledReturns, state.canceledStarts)
	}
	for range state.canceledReturns {
		if err := <-state.results; !errors.Is(err, context.Canceled) {
			t.Errorf("waiter error = %v, want cancellation", err)
		}
	}
}

func (barrier *hashBarrier) releaseHolders(waiters waiterState) []error {
	close(barrier.resume)
	holderErrors := make([]error, cap(barrier.holders))
	for i := range holderErrors {
		holderErrors[i] = <-barrier.holders
	}
	for range cap(waiters.results) - waiters.canceledReturns {
		<-waiters.results
	}
	return holderErrors
}

func wantHoldersCompleted(t *testing.T, holderErrors []error) {
	t.Helper()
	for _, err := range holderErrors {
		if err != nil {
			t.Error(err)
		}
	}
}

func (barrier *hashBarrier) wantReusable(t *testing.T) {
	t.Helper()
	input := mocks.Phrase()
	hasher := barrier.hasher
	before := barrier.starts.Load()
	stored := storedHash(t, hasher, input)
	if barrier.starts.Load() != before+1 {
		t.Errorf("reuse starts = %d", barrier.starts.Load()-before)
	}
	match, err := hasher.Verify(t.Context(), input, stored)
	wantVerification(t, match, err, password.Match{Matches: true}, nil)
}
