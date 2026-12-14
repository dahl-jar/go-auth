package passwordtests

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/password/tests/mocks"
)

func TestShouldWriteArgonByDefault(t *testing.T) {
	hasher := newHasher(t, password.Config{})
	input := mocks.BcryptLimit() + mocks.Suffix
	first := storedHash(t, hasher, input)

	second, err := hasher.Hash(t.Context(), input)

	must(t, err)
	firstSalt := wantDefaultHash(t, first, input)
	secondSalt := wantDefaultHash(t, second, input)
	if bytes.Equal(firstSalt, secondSalt) {
		t.Error("Hash reused a salt")
	}
}

func TestShouldVerifyArgonPasswords(t *testing.T) {
	t.Parallel()
	hasher := newHasher(t, fastConfig)
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)
	for _, tc := range []struct {
		name, input string
		want        password.Match
	}{
		{"should accept the correct password", input, password.Match{Matches: true}},
		{"should reject the wrong password", input + mocks.Suffix, password.Match{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()

			match, err := hasher.Verify(ctx, tc.input, stored)

			wantVerification(t, match, err, tc.want, nil)
		})
	}
}

func TestShouldRequestReplacementForChangedCosts(t *testing.T) {
	t.Parallel()
	input := mocks.Phrase()
	stored := storedHash(t, newHasher(t, fastConfig), input)
	t.Run("should keep Argon hashes when writing bcrypt", func(t *testing.T) {
		config := fastConfig
		config.Argon2MemoryKiB, config.WriteBcrypt = higherMemory, true
		hasher := newHasher(t, config)

		match, err := hasher.Verify(t.Context(), input, stored)

		wantVerification(t, match, err, password.Match{Matches: true}, nil)
	})
	for name, config := range changedCosts() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hasher := newHasher(t, config)
			t.Run("should request replacement on a match", func(t *testing.T) {
				ctx := t.Context()

				match, err := hasher.Verify(ctx, input, stored)

				wantVerification(t, match, err, password.Match{Matches: true, NeedsRehash: true}, nil)
			})
			t.Run("should not replace on a mismatch", func(t *testing.T) {
				wrong := input + mocks.Suffix

				match, err := hasher.Verify(t.Context(), wrong, stored)

				wantVerification(t, match, err, password.Match{}, nil)
			})
		})
	}
}

func TestShouldVerifySpringPasswords(t *testing.T) {
	t.Parallel()
	input := mocks.Phrase()
	body := springBody(t, input)
	upgrade := fastConfig
	upgrade.UpgradeBcrypt = true
	keep, replace := newHasher(t, fastConfig), newHasher(t, upgrade)
	for _, prefix := range []string{springPrefix, "$2b$", "$2y$", "$2$"} {
		t.Run("should verify "+prefix, func(t *testing.T) {
			t.Parallel()
			stored := prefix + body
			for _, tc := range []struct {
				name   string
				hasher *password.Hasher
				input  string
				want   password.Match
			}{
				{"should keep a match", keep, input, password.Match{Matches: true}},
				{"should upgrade a match", replace, input, password.Match{Matches: true, NeedsRehash: true}},
				{"should reject a mismatch", keep, input + mocks.Suffix, password.Match{}},
				{"should not upgrade a mismatch", replace, input + mocks.Suffix, password.Match{}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					match, err := tc.hasher.Verify(ctx, tc.input, stored)

					wantVerification(t, match, err, tc.want, nil)
				})
			}
		})
	}
}

func TestShouldWriteBcryptAtCostTen(t *testing.T) {
	t.Parallel()
	hasher := bcryptWriter(t)
	input := mocks.BcryptLimit()

	stored, err := hasher.Hash(t.Context(), input)

	must(t, err)
	wantSpringHash(t, stored, input)
}

func TestShouldVerifyBcryptAtByteLimit(t *testing.T) {
	hasher := bcryptWriter(t)
	input := mocks.BcryptLimit()
	stored := storedHash(t, hasher, input)

	match, err := hasher.Verify(t.Context(), input, stored)

	wantVerification(t, match, err, password.Match{Matches: true}, nil)
}

func TestShouldRejectLongBcryptPasswords(t *testing.T) {
	t.Parallel()
	hasher := bcryptWriter(t)
	prefix := mocks.BcryptLimit()
	input := prefix + mocks.Suffix
	t.Run("should reject an oversized write", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()

		stored, err := hasher.Hash(ctx, input)

		wantRejectedHash(t, stored, err, password.ErrTooLong)
	})
	t.Run("should not match a truncated password", func(t *testing.T) {
		t.Parallel()
		stored := storedHash(t, hasher, prefix)

		match, err := hasher.Verify(t.Context(), input, stored)

		wantVerification(t, match, err, password.Match{}, nil)
	})
	t.Run("should still reject a malformed hash", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()

		match, err := hasher.Verify(ctx, input, springPrefix)

		wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
	})
	t.Run("should compare an absent user", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()

		err := hasher.VerifyAbsentUser(ctx, input)

		must(t, err)
	})
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	t.Parallel()
	slots, memory, flags := fastConfig, fastConfig, fastConfig
	slots.MaxConcurrentHashes = -1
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

			hasher, err := password.NewHasher(tc.config)

			if hasher != nil || err == nil || err.Error() != tc.want {
				t.Errorf("NewHasher returned hasher = %t, error = %v, want nil and %q", hasher != nil, err, tc.want)
			}
		})
	}
}

func TestShouldAcceptBoundaryCosts(t *testing.T) {
	t.Parallel()
	hasher := boundaryHasher(t)
	input := mocks.Phrase()

	stored, err := hasher.Hash(t.Context(), input)

	must(t, err)
	if !strings.HasPrefix(stored, boundaryHeader) {
		t.Errorf("missing header %q", boundaryHeader)
	}
}

func TestShouldVerifyBoundaryCosts(t *testing.T) {
	hasher := boundaryHasher(t)
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)

	match, err := hasher.Verify(t.Context(), input, stored)

	wantVerification(t, match, err, password.Match{Matches: true}, nil)
}

func TestShouldRefuseMalformedHashes(t *testing.T) {
	t.Parallel()
	hasher := newHasher(t, fastConfig)
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)
	encoded := bcryptHash(t, input)
	for _, tc := range []malformedHash{
		{"should reject an extra bcrypt byte", encoded + mocks.Suffix},
		{"should reject an invalid bcrypt salt", springHeader + "!" + encoded[len(springHeader)+1:]},
		{"should reject an invalid bcrypt checksum", encoded[:len(encoded)-1] + "!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter := countingHasher(t, fastConfig)

			match, err := counter.hasher.Verify(t.Context(), input, tc.stored)

			wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
			counter.wantStarts(t, 0)
		})
	}
	for _, tc := range malformedHashes(input, stored) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()

			match, err := hasher.Verify(ctx, input, tc.stored)

			wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
		})
	}
}

func TestShouldRejectExcessiveStoredCosts(t *testing.T) {
	t.Parallel()
	hasher := newHasher(t, fastConfig)
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)
	for _, tc := range []struct{ name, parameters string }{
		{"should reject excessive memory", "m=131073,t=1,p=1"},
		{"should reject excessive time", "m=64,t=7,p=1"},
		{"should reject excessive threads", "m=128,t=1,p=9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			excessive := strings.Replace(stored, fastParameters, tc.parameters, 1)

			match, err := hasher.Verify(t.Context(), input, excessive)

			wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
		})
	}
	encoded := bcryptHash(t, input)
	t.Run("should reject bcrypt above its cost ceiling", func(t *testing.T) {
		counter := countingHasher(t, fastConfig)
		excessive := strings.ReplaceAll(encoded, "$2a$14$", "$2a$15$")

		match, err := counter.hasher.Verify(t.Context(), input, excessive)

		wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
		counter.wantStarts(t, 0)
	})
	t.Run("should accept bcrypt through its cost ceiling", func(t *testing.T) {
		ctx := t.Context()

		match, err := hasher.Verify(ctx, input, encoded)

		wantVerification(t, match, err, password.Match{Matches: true}, nil)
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
			atCeiling := ceilingHash(input, tc.memory, tc.threads)

			match, err := hasher.Verify(t.Context(), input, atCeiling)

			wantVerification(t, match, err, password.Match{Matches: true, NeedsRehash: true}, nil)
		})
	}
	config := fastConfig
	config.Argon2Time = extendedTime
	extended := newHasher(t, config)
	own := storedHash(t, extended, input)
	t.Run("should accept the configured time ceiling", func(t *testing.T) {
		ctx := t.Context()

		match, err := extended.Verify(ctx, input, own)

		wantVerification(t, match, err, password.Match{Matches: true}, nil)
	})
	t.Run("should reject time above the configured ceiling", func(t *testing.T) {
		excessive := strings.Replace(own, "t=7", "t=8", 1)

		match, err := extended.Verify(t.Context(), input, excessive)

		wantVerification(t, match, err, password.Match{}, password.ErrHashMalformed)
	})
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
			config := fastConfig
			config.WriteBcrypt = tc.bcrypt
			counter := countingHasher(t, config)
			for name, input := range map[string]string{"should compare a password": mocks.Phrase(), "should compare empty input": ""} {
				t.Run(name, func(t *testing.T) {
					before := counter.starts

					err := counter.hasher.VerifyAbsentUser(t.Context(), input)

					must(t, err)
					counter.wantStarts(t, before+1)
				})
			}
			t.Run("should skip canceled requests", func(t *testing.T) {
				ctx := canceledContext(t)
				before := counter.starts

				err := counter.hasher.VerifyAbsentUser(ctx, mocks.Phrase())

				if !errors.Is(err, context.Canceled) {
					t.Errorf("expected cancellation, got %v", err)
				}
				counter.wantStarts(t, before)
			})
		})
	}
}

func TestShouldRespectHashCapacity(t *testing.T) {
	for _, tc := range []struct {
		name            string
		capacity, slots int
	}{
		{"should default to one slot", 0, 1}, {"should allow two slots", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				barrier := newHashBarrier(t, tc.capacity, tc.slots)
				hasher := barrier.hasher

				for range tc.slots {
					go func() {
						_, err := hasher.Hash(t.Context(), mocks.Phrase())
						barrier.holders <- err
					}()
				}
				synctest.Wait()

				barrier.wantHoldersBlocked(t, tc.slots)

				input := mocks.Phrase()

				waiters := barrier.cancelWaiters(t, func(ctx context.Context) error {
					_, err := hasher.Hash(ctx, input)
					return err
				}, func(ctx context.Context) error {
					_, err := hasher.Verify(ctx, input, barrier.stored)
					return err
				}, func(ctx context.Context) error { return hasher.VerifyAbsentUser(ctx, input) })

				waiters.wantCanceled(t)

				holderErrors := barrier.releaseHolders(waiters)

				wantHoldersCompleted(t, holderErrors)
				barrier.wantReusable(t)
			})
		})
	}
}

func TestShouldReleaseHashSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hasher := newHasher(t, fastConfig)
		input := mocks.Phrase()
		stored := storedHash(t, hasher, input)
		for _, tc := range []struct {
			input, stored string
			want          password.Match
			expectedError error
		}{
			{input + mocks.Suffix, stored, password.Match{}, nil},
			{input, springPrefix, password.Match{}, password.ErrHashMalformed},
			{input, stored, password.Match{Matches: true}, nil},
		} {
			ctx := t.Context()

			match, err := hasher.Verify(ctx, tc.input, tc.stored)

			wantVerification(t, match, err, tc.want, tc.expectedError)
		}
	})
}

func TestShouldRejectCanceledHashRequests(t *testing.T) {
	t.Parallel()
	const attempts = 32
	input := mocks.Phrase()
	t.Run("should skip canceled writes", func(t *testing.T) {
		t.Parallel()
		counter := countingHasher(t, fastConfig)
		ctx := canceledContext(t)
		for range attempts {
			hasher := counter.hasher

			rejected, err := hasher.Hash(ctx, input)

			wantRejectedHash(t, rejected, err, context.Canceled)
			counter.wantStarts(t, 0)
		}
	})
	t.Run("should skip canceled verification", func(t *testing.T) {
		t.Parallel()
		counter := countingHasher(t, fastConfig)
		stored := storedHash(t, counter.hasher, input)
		counter.starts = 0
		ctx := canceledContext(t)
		for range attempts {
			hasher := counter.hasher

			match, err := hasher.Verify(ctx, input, stored)

			wantVerification(t, match, err, password.Match{}, context.Canceled)
			counter.wantStarts(t, 0)
		}
	})
}
