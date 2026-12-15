package passwordtests

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"testing/synctest"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	"github.com/dahl-jar/go-auth/library/password"
	"github.com/dahl-jar/go-auth/library/password/tests/mocks"
)

func TestShouldWriteArgonByDefault(t *testing.T) {
	hasher := testsetup.NewPasswordHasher(t, password.Config{})
	input := mocks.BcryptLimit() + mocks.Suffix
	first := storedHash(t, hasher, input)

	second, err := hasher.Hash(t.Context(), input)

	testlogs.Must(t, err)
	firstSalt := wantDefaultHash(t, first, input)
	secondSalt := wantDefaultHash(t, second, input)
	if bytes.Equal(firstSalt, secondSalt) {
		t.Error("Hash reused a salt")
	}
}

func TestShouldRequestReplacementForChangedCosts(t *testing.T) {
	t.Parallel()
	input := mocks.Phrase()
	stored := storedHash(t, testsetup.NewPasswordHasher(t, testsetup.FastPasswordConfig()), input)
	t.Run("should keep Argon hashes when writing bcrypt", func(t *testing.T) {
		config := testsetup.FastPasswordConfig()
		config.Argon2MemoryKiB, config.WriteBcrypt = higherMemory, true
		hasher := testsetup.NewPasswordHasher(t, config)

		match, err := hasher.Verify(t.Context(), input, stored)

		wantVerification(t, match, err, password.Match{Matches: true}, nil)
	})
	for name, config := range changedCosts() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hasher := testsetup.NewPasswordHasher(t, config)
			t.Run("should request replacement on a match", func(t *testing.T) {
				ctx := t.Context()

				match, err := hasher.Verify(ctx, input, stored)

				wantVerification(t, match, err, password.Match{Matches: true, NeedsRehash: true}, nil)
			})
			if config.Argon2MemoryKiB == higherMemory {
				t.Run("should not replace on a mismatch", func(t *testing.T) {
					wrong := input + mocks.Suffix

					match, err := hasher.Verify(t.Context(), wrong, stored)

					wantVerification(t, match, err, password.Match{}, nil)
				})
			}
		})
	}
}

func TestShouldVerifySpringPasswords(t *testing.T) {
	t.Parallel()
	input := mocks.Phrase()
	body := springBody(t, input)
	upgrade := testsetup.FastPasswordConfig()
	upgrade.UpgradeBcrypt = true
	keep, replace := testsetup.NewPasswordHasher(t, testsetup.FastPasswordConfig()), testsetup.NewPasswordHasher(t, upgrade)
	t.Run("should verify "+springPrefix, func(t *testing.T) {
		t.Parallel()
		stored := springPrefix + body
		for _, tc := range []struct {
			name  string
			input string
			want  password.Match
		}{
			{"should upgrade a match", input, password.Match{Matches: true, NeedsRehash: true}},
			{"should not upgrade a mismatch", input + mocks.Suffix, password.Match{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()

				match, err := replace.Verify(ctx, tc.input, stored)

				wantVerification(t, match, err, tc.want, nil)
			})
		}
	})
	for _, prefix := range []string{"$2b$", "$2y$", "$2$"} {
		t.Run("should verify "+prefix, func(t *testing.T) {
			t.Parallel()
			stored := prefix + body
			t.Run("should keep a match", func(t *testing.T) {
				ctx := t.Context()

				match, err := keep.Verify(ctx, input, stored)

				wantVerification(t, match, err, password.Match{Matches: true}, nil)
			})
		})
	}
}

func TestShouldWriteBcryptAtCostTen(t *testing.T) {
	t.Parallel()
	hasher := bcryptWriter(t)
	input := mocks.BcryptLimit()

	stored, err := hasher.Hash(t.Context(), input)

	testlogs.Must(t, err)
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
}

func TestShouldRejectInvalidSettings(t *testing.T) {
	t.Parallel()
	slots, memory, flags := testsetup.FastPasswordConfig(), testsetup.FastPasswordConfig(), testsetup.FastPasswordConfig()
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

func TestShouldVerifyBoundaryCosts(t *testing.T) {
	hasher := boundaryHasher(t)
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)

	match, err := hasher.Verify(t.Context(), input, stored)

	if !strings.HasPrefix(stored, boundaryHeader) {
		t.Errorf("missing header %q", boundaryHeader)
	}
	wantVerification(t, match, err, password.Match{Matches: true}, nil)
}

func TestShouldRefuseMalformedHashes(t *testing.T) {
	t.Parallel()
	hasher := testsetup.NewPasswordHasher(t, testsetup.FastPasswordConfig())
	input := mocks.Phrase()
	stored := storedHash(t, hasher, input)
	encoded := bcryptHash(t, input)
	for _, tc := range []malformedHash{
		{"should reject an extra bcrypt byte", encoded + mocks.Suffix},
		{"should reject an invalid bcrypt checksum", encoded[:len(encoded)-1] + "!"},
		{"should reject an invalid bcrypt salt", springHeader + "!" + encoded[len(springHeader)+1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter := countingHasher(t, testsetup.FastPasswordConfig())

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
	hasher := testsetup.NewPasswordHasher(t, testsetup.FastPasswordConfig())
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
		counter := countingHasher(t, testsetup.FastPasswordConfig())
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
	config := testsetup.FastPasswordConfig()
	config.Argon2Time = extendedTime
	extended := testsetup.NewPasswordHasher(t, config)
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
	for _, example := range []struct {
		name   string
		bcrypt bool
	}{
		{"should compare with Argon2id", false}, {"should compare with bcrypt", true},
	} {
		t.Run(example.name, func(t *testing.T) {
			t.Parallel()
			config := testsetup.FastPasswordConfig()
			config.WriteBcrypt = example.bcrypt
			counter := countingHasher(t, config)
			t.Run("should compare a password", func(t *testing.T) {
				before := counter.starts

				err := counter.hasher.VerifyAbsentUser(t.Context(), mocks.Phrase())

				testlogs.Must(t, err)
				counter.wantStarts(t, before+1)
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
		hasher := testsetup.NewPasswordHasher(t, testsetup.FastPasswordConfig())
		input := mocks.Phrase()
		stored := storedHash(t, hasher, input)
		for _, tc := range []struct {
			input, stored string
			want          password.Match
			expectedError error
		}{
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
		counter := countingHasher(t, testsetup.FastPasswordConfig())
		ctx := canceledContext(t)
		for range attempts {
			hasher := counter.hasher

			rejected, err := hasher.Hash(ctx, input)

			wantRejectedHash(t, rejected, err, context.Canceled)
			counter.wantStarts(t, 0)
		}
	})
}
