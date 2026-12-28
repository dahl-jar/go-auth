package ratelimittests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	testsetup "github.com/dahl-jar/go-auth/library/internal/test-setup"
	postgresstore "github.com/dahl-jar/go-auth/library/postgres-store"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/rate-limit/tests/mocks"
)

const (
	epochSeconds    = 1800000000
	fractionalNanos = 123456789
	overrideTokens  = 2
	overridePeriod  = 3 * time.Second
	retryHeader     = "Retry-After"
	forwardedHeader = "X-Forwarded-For"
	cloudHeader     = "CF-Connecting-IP"
	problemType     = "application/problem+json"
	limitedDetail   = "Too many requests"
	failureDetail   = "An unexpected error occurred"
	loginPrefix     = "login:"
)

type limitFixture struct {
	pool  *pgxpool.Pool
	store *mocks.ObservedStore
	clock *testsetup.Clock
	logs  bytes.Buffer
	calls int
}

func newLimitFixture(t *testing.T) *limitFixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	return &limitFixture{
		pool:  pool,
		store: &mocks.ObservedStore{Store: postgresstore.NewRateLimitStore(pool)},
		clock: testsetup.NewClock(time.Unix(epochSeconds, fractionalNanos).UTC()),
	}
}

func (fixture *limitFixture) config() ratelimit.Config {
	return ratelimit.Config{Store: fixture.store, Now: fixture.clock.Now, Logger: testlogs.NewJSONLogger(&fixture.logs, slog.LevelDebug)}
}

func loginOverride() ratelimit.Limit {
	return ratelimit.Limit{Capacity: 1, RefillTokens: overrideTokens, RefillPeriod: overridePeriod}
}

func requireService(t *testing.T, config ratelimit.Config) *ratelimit.Service {
	t.Helper()
	service, err := ratelimit.NewService(config)
	testlogs.Must(t, err)
	return service
}

func (fixture *limitFixture) next(writer http.ResponseWriter, _ *http.Request) {
	fixture.calls++
	writer.WriteHeader(http.StatusNoContent)
}

func limitRequest(ctx context.Context, peer string, forwarded ...string) *http.Request {
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
	request.RemoteAddr = net.JoinHostPort(peer, mocks.Port)
	for _, line := range forwarded {
		request.Header.Add(forwardedHeader, line)
	}
	return request
}

func requireExhausted(t *testing.T, handler http.Handler, capacity int64) {
	t.Helper()
	for index := range capacity {
		writer := httptest.NewRecorder()
		handler.ServeHTTP(writer, limitRequest(t.Context(), mocks.Client))
		if writer.Code != http.StatusNoContent {
			t.Fatalf("request %d: got %d, want 204", index+1, writer.Code)
		}
	}
}

func (fixture *limitFixture) wantTake(t *testing.T, key string) {
	t.Helper()
	instant := fixture.clock.Now().Truncate(time.Microsecond)
	if fixture.store.Key != key || !fixture.store.TakenAt.Equal(instant) {
		t.Fatalf("Take got %q at %v, want %q at %v", fixture.store.Key, fixture.store.TakenAt, key, instant)
	}
}

func (fixture *limitFixture) wantRefill(t *testing.T, handler http.Handler, limit ratelimit.Limit) {
	t.Helper()
	fixture.clock.Advance(limit.RefillPeriod)
	retry := httptest.NewRecorder()
	handler.ServeHTTP(retry, limitRequest(t.Context(), mocks.Client))
	if retry.Code != http.StatusNoContent || int64(fixture.calls) != limit.Capacity+1 {
		t.Fatalf("retry got %d and %d calls", retry.Code, fixture.calls)
	}
}

func (fixture *limitFixture) wantBlocked(t *testing.T, writer *httptest.ResponseRecorder, status int, wait string) {
	t.Helper()
	if fixture.calls != 0 {
		t.Fatalf("blocked request reached next %d times", fixture.calls)
	}
	wantProblem(t, writer, status, wait)
}

func wantProblem(t *testing.T, writer *httptest.ResponseRecorder, status int, wait string) {
	t.Helper()
	result := writer.Result()
	testlogs.Must(t, result.Body.Close())
	headers := http.Header{"Content-Type": {problemType}, "Cache-Control": {"no-store"}}
	if wait != "" {
		headers.Set(retryHeader, wait)
	}
	if result.StatusCode != status || !reflect.DeepEqual(result.Header, headers) {
		t.Fatalf("got %d %v, want %d %v", result.StatusCode, result.Header, status, headers)
	}
	detail := failureDetail
	if status == http.StatusTooManyRequests {
		detail = limitedDetail
	}
	expected := fmt.Sprintf(`{"type":"about:blank","title":%q,"status":%d,"detail":%q}`, http.StatusText(status), status, detail)
	var compact bytes.Buffer
	testlogs.Must(t, json.Compact(&compact, writer.Body.Bytes()))
	if compact.String() != expected {
		t.Fatalf("got %s, want %s", compact.String(), expected)
	}
}

func wantReport(t *testing.T, logs []byte, level, message string, forbidden ...string) {
	t.Helper()
	testlogs.WantNoSecrets(t, logs, nil, forbidden...)
	if level == "" {
		testlogs.WantLines(t, logs, testlogs.InOrder)
		return
	}
	testlogs.WantLines(t, logs, testlogs.InOrder, testlogs.Line{slog.LevelKey: level, slog.MessageKey: message, "action": "login"})
}

func mountPanic(mount func()) (value any) {
	defer func() { value = recover() }()
	mount()
	return nil
}

type requestKey struct{}

type storeReports struct {
	causes         []error
	requestContext context.Context
}

func (reports *storeReports) record(ctx context.Context, err error) {
	reports.causes = append(reports.causes, err)
	reports.requestContext = ctx
}

func (reports *storeReports) wantCause(t *testing.T, cause error) {
	t.Helper()
	if len(reports.causes) != 1 {
		t.Fatalf("got %d callbacks, want one", len(reports.causes))
	}
	testlogs.WantError(t, reports.causes[0], cause)
}

func (reports *storeReports) wantFailure(t *testing.T, failure error) {
	t.Helper()
	reports.wantCause(t, failure)
	if err := reports.requestContext.Err(); err != nil {
		t.Fatalf("store callback inherited %v", err)
	}
	if reports.requestContext.Value(requestKey{}) != mocks.Client {
		t.Fatal("store callback lost request value")
	}
}
