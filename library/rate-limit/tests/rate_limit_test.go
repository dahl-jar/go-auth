package ratelimittests

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/rate-limit/tests/mocks"
)

const (
	defaultBatch     = 1000
	customBatch      = 1
	loginCapacity    = 10
	standardCapacity = 5
	emailCapacity    = 3
	loginPeriod      = 6 * time.Second
	standardPeriod   = time.Minute
	emailPeriod      = 5 * time.Minute
	unknownAction    = "other"
	overrideWait     = "2"
	mappedProxyRange = "::ffff:10.0.0.0/120"
)

func TestShouldApplyActionLimits(t *testing.T) {
	login := ratelimit.Limit{Capacity: loginCapacity, RefillTokens: 1, RefillPeriod: loginPeriod}
	standard := ratelimit.Limit{Capacity: standardCapacity, RefillTokens: 1, RefillPeriod: standardPeriod}
	email := ratelimit.Limit{Capacity: emailCapacity, RefillTokens: 1, RefillPeriod: emailPeriod}
	for _, row := range []struct {
		name     string
		action   ratelimit.Action
		prefix   string
		limit    ratelimit.Limit
		override bool
	}{
		{"should limit login", ratelimit.ActionLogin, loginPrefix, login, false},
		{"should limit signup", ratelimit.ActionSignup, "signup:", standard, false},
		{"should limit resend", ratelimit.ActionResend, "resend:", email, false},
		{"should limit verification", ratelimit.ActionVerification, "verification:", standard, false},
		{"should limit reset requests", ratelimit.ActionResetRequest, "reset_request:", email, false},
		{"should limit reset confirmations", ratelimit.ActionResetConfirm, "reset_confirm:", standard, false},
		{"should limit password changes", ratelimit.ActionPasswordChange, "password_change:", standard, false},
		{"should limit account deletion", ratelimit.ActionAccountDeletion, "account_deletion:", standard, false},
		{"should copy login override", ratelimit.ActionLogin, loginPrefix, loginOverride(), true},
		{"should preserve signup default", ratelimit.ActionSignup, "signup:", standard, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newLimitFixture(t)
			config := fixture.config()
			if row.override {
				config.Limits = map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionLogin: loginOverride()}
			}
			service := requireService(t, config)
			if row.override {
				config.Limits[ratelimit.ActionLogin] = login
			}
			handler := service.Limit(row.action)(http.HandlerFunc(fixture.next))
			requireExhausted(t, handler, row.limit.Capacity)
			blocked := httptest.NewRecorder()
			wait := strconv.FormatInt(int64(row.limit.RefillPeriod/time.Second), 10)
			if row.limit == loginOverride() {
				wait = overrideWait
			}

			handler.ServeHTTP(blocked, limitRequest(t.Context(), mocks.Client))

			wantProblem(t, blocked, http.StatusTooManyRequests, wait)
			fixture.wantTake(t, row.prefix+mocks.Client)
			if fixture.store.Limit != row.limit || int64(fixture.calls) != row.limit.Capacity {
				t.Fatalf("got limit %+v and %d calls, want %+v and %d", fixture.store.Limit, fixture.calls, row.limit, row.limit.Capacity)
			}
			fixture.wantRefill(t, handler, row.limit)
		})
	}
}

func singleToken() ratelimit.Limit {
	return ratelimit.Limit{Capacity: 1, RefillTokens: 1, RefillPeriod: time.Second}
}

func TestShouldRejectInvalidLimits(t *testing.T) {
	mappedRange := netip.MustParsePrefix(mappedProxyRange)
	for _, row := range []struct {
		name       string
		invalidate func(*ratelimit.Config, *ratelimit.Limit)
	}{
		{"should require a store", func(config *ratelimit.Config, _ *ratelimit.Limit) { config.Store = nil }},
		{"should reject unknown action", func(config *ratelimit.Config, limit *ratelimit.Limit) { config.Limits[unknownAction] = *limit }},
		{"should require capacity", func(_ *ratelimit.Config, limit *ratelimit.Limit) { limit.Capacity = 0 }},
		{"should require tokens", func(_ *ratelimit.Config, limit *ratelimit.Limit) { limit.RefillTokens = 0 }},
		{"should require a full second", func(_ *ratelimit.Config, limit *ratelimit.Limit) { limit.RefillPeriod -= time.Nanosecond }},
		{"should reject negative batch", func(config *ratelimit.Config, _ *ratelimit.Limit) { config.PurgeBatch = -1 }},
		{"should reject invalid trusted range", func(config *ratelimit.Config, _ *ratelimit.Limit) { config.TrustedProxies = []netip.Prefix{{}} }},
		{"should reject IPv4-mapped trusted range", func(config *ratelimit.Config, _ *ratelimit.Limit) {
			config.TrustedProxies = []netip.Prefix{mappedRange}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			config := ratelimit.Config{Store: &mocks.ObservedStore{}, Limits: make(map[ratelimit.Action]ratelimit.Limit)}
			limit := singleToken()
			row.invalidate(&config, &limit)
			config.Limits[ratelimit.ActionLogin] = limit

			service, err := ratelimit.NewService(config)

			if err == nil || service != nil {
				t.Fatalf("got service %v and err %v, want nil service and error", service, err)
			}
		})
	}
}

func TestShouldRejectInvalidMounts(t *testing.T) {
	const uninitialized = "ratelimit: uninitialized service"
	service := requireService(t, ratelimit.Config{Store: &mocks.ObservedStore{}})
	var missing *ratelimit.Service
	for _, row := range []struct {
		name, message string
		mount         func()
	}{
		{"should reject unknown action", "ratelimit: unknown action", func() { service.Limit(unknownAction) }},
		{"should reject nil service", uninitialized, func() { missing.Limit(ratelimit.ActionLogin) }},
		{"should reject zero service", uninitialized, func() { new(ratelimit.Service).Limit(ratelimit.ActionLogin) }},
		{"should reject nil handler", "ratelimit: nil next handler", func() { service.Limit(ratelimit.ActionLogin)(nil) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			first := mountPanic(row.mount)
			second := mountPanic(row.mount)

			if first != row.message || second != row.message {
				t.Fatalf("panics %v and %v, want %q", first, second, row.message)
			}
		})
	}
}

func TestShouldPurgeWithServiceSettings(t *testing.T) {
	for _, row := range []struct {
		name            string
		batch, expected int
		count           int64
	}{
		{"should use default batch", 0, defaultBatch, 0},
		{"should delete full bucket with custom batch", customBatch, customBatch, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newLimitFixture(t)
			config := fixture.config()
			config.PurgeBatch = row.batch
			config.Limits = map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionLogin: singleToken()}
			service := requireService(t, config)
			if row.count != 0 {
				requireExhausted(t, service.Limit(ratelimit.ActionLogin)(http.HandlerFunc(fixture.next)), 1)
			}
			instant := fixture.clock.Advance(time.Second).Truncate(time.Microsecond)

			count, err := service.PurgeExpired(t.Context())

			testlogs.Must(t, err)
			if login := fixture.store.Limits[ratelimit.ActionLogin]; login != singleToken() {
				t.Fatalf("purge login limit %+v, want %+v", login, singleToken())
			}
			if count != row.count || fixture.store.Batch != row.expected || !fixture.store.DeletedAt.Equal(instant) {
				t.Fatalf("purge got %d rows, batch %d at %v; want %d, %d at %v", count, fixture.store.Batch, fixture.store.DeletedAt, row.count, row.expected, instant)
			}
			testlogs.WantLines(t, fixture.logs.Bytes(), testlogs.InOrder, testlogs.Line{slog.LevelKey: slog.LevelInfo.String(), slog.MessageKey: "purged full buckets", "count": row.count})
		})
	}
	t.Run("should retain deletion error", func(t *testing.T) {
		fixture := newLimitFixture(t)
		service := requireService(t, fixture.config())
		cause := testlocks.ClosePool(t, fixture.pool)
		fixture.clock.Advance(time.Second)

		_, err := service.PurgeExpired(t.Context())

		if !errors.Is(err, cause) {
			t.Fatalf("got %v, want closed pool cause", err)
		}
		testlogs.WantLines(t, fixture.logs.Bytes(), testlogs.InOrder)
	})
	t.Run("should reject uninitialized services", func(t *testing.T) {
		var missing *ratelimit.Service

		_, nilError := missing.PurgeExpired(t.Context())
		_, zeroError := new(ratelimit.Service).PurgeExpired(t.Context())

		if !errors.Is(nilError, ratelimit.ErrUninitialized) || !errors.Is(zeroError, ratelimit.ErrUninitialized) || nilError.Error() == "" || nilError.Error() != zeroError.Error() {
			t.Fatalf("initialization errors: %v and %v", nilError, zeroError)
		}
	})
}
