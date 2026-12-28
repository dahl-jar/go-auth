package ratelimittests

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	testlocks "github.com/dahl-jar/go-auth/library/internal/test-locks"
	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/rate-limit/tests/mocks"
)

const (
	noForwarded     = "no_forwarded_address"
	unreadable      = "unreadable_peer"
	fallbackMessage = "rate limit used fallback address"
	limitedMessage  = "rate limit exceeded"
	failureMessage  = "rate limit store failed"
	minimumWait     = "1"
)

type addressCase struct {
	name, peer, address, reason string
	forwarded                   []string
	cloud, withoutRanges        bool
	remote, extraRange          string
}

func (row addressCase) handler(t *testing.T, fixture *limitFixture) http.Handler {
	t.Helper()
	config := fixture.config()
	if !row.withoutRanges {
		config.TrustedProxies = []netip.Prefix{netip.MustParsePrefix(mocks.PeerRange), netip.MustParsePrefix(mocks.HopRange)}
	}
	if row.extraRange != "" {
		config.TrustedProxies = append(config.TrustedProxies, netip.MustParsePrefix(row.extraRange))
	}
	service := requireService(t, config)
	for index := range config.TrustedProxies {
		config.TrustedProxies[index] = netip.MustParsePrefix(mocks.Client + "/32")
	}
	return service.Limit(ratelimit.ActionLogin)(http.HandlerFunc(fixture.next))
}

func (row addressCase) wantFallback(t *testing.T, logs []byte) {
	t.Helper()
	testlogs.WantNoSecrets(t, logs, nil, row.peer, row.remote, mocks.Client, mocks.Forged, mocks.Hop, mocks.Other, mocks.Peer)
	testlogs.WantNoSecrets(t, logs, nil, row.forwarded...)
	if row.reason == "" {
		testlogs.WantLines(t, logs, testlogs.InOrder)
		return
	}
	testlogs.WantLines(t, logs, testlogs.InOrder, testlogs.Line{
		slog.LevelKey: slog.LevelWarn.String(), slog.MessageKey: fallbackMessage, "action": "login", "reason": row.reason,
	})
}

func TestShouldCountClientAddress(t *testing.T) {
	const chain = mocks.Forged + ", " + mocks.Other + ", " + mocks.Client + ", " + mocks.Hop
	forged := []string{mocks.Forged}
	for _, row := range []addressCase{
		{name: "should ignore forwarding without ranges", peer: mocks.Client, address: mocks.Client, forwarded: forged, withoutRanges: true},
		{name: "should ignore untrusted peer header", peer: mocks.Client, address: mocks.Client, forwarded: forged},
		{name: "should stop at nearest untrusted client", peer: mocks.Peer, address: mocks.Client, forwarded: []string{chain}},
		{name: "should join header lines", peer: mocks.Peer, address: mocks.Client, forwarded: []string{mocks.Forged, mocks.Client, mocks.Hop}},
		{name: "should stop at malformed entry", peer: mocks.Peer, address: mocks.Peer, forwarded: []string{mocks.Client + ", bad, " + mocks.Hop}, reason: noForwarded},
		{name: "should stop at empty entry", peer: mocks.Peer, address: mocks.Peer, forwarded: []string{mocks.Client, ", " + mocks.Hop}, reason: noForwarded},
		{name: "should fall back for trusted hops only", peer: mocks.Peer, address: mocks.Peer, forwarded: []string{mocks.Hop}, reason: noForwarded},
		{name: "should ignore cloud header without forwarding", peer: mocks.Peer, address: mocks.Peer, cloud: true, reason: noForwarded},
		{name: "should count IPv4-mapped peer as IPv4", peer: mocks.MappedClient, address: mocks.Client},
		{name: "should share a network", peer: mocks.SecondHost, address: mocks.FirstNetwork},
		{name: "should count unreadable peer as unknown", peer: mocks.Client, remote: mocks.InvalidPeer, address: "unknown", forwarded: forged, reason: unreadable},
		{name: "should check exact proxy before masking", peer: mocks.FirstHost, address: mocks.Client, extraRange: mocks.FirstHost + "/128", forwarded: []string{mocks.Client}},
		{name: "should accept peer without port", peer: mocks.Client, remote: mocks.Client, address: mocks.Client, forwarded: forged},
		{name: "should count IPv4-mapped forwarded addresses as IPv4", peer: mocks.Peer, address: mocks.Client, forwarded: []string{mocks.MappedClient + ", " + mocks.MappedHop}},
		{name: "should trust zoned peer", peer: mocks.ZonedPeer, address: mocks.Client, extraRange: mocks.ZonedRange, forwarded: []string{mocks.Client}},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newLimitFixture(t)
			handler := row.handler(t, fixture)
			request := limitRequest(t.Context(), row.peer, row.forwarded...)
			if row.remote != "" {
				request.RemoteAddr = row.remote
			}
			if row.cloud {
				request.Header.Set(cloudHeader, mocks.Forged)
			}
			writer := httptest.NewRecorder()

			handler.ServeHTTP(writer, request)

			if writer.Code != http.StatusNoContent || fixture.calls != 1 {
				t.Fatalf("got %d and %d calls", writer.Code, fixture.calls)
			}
			fixture.wantTake(t, loginPrefix+row.address)
			row.wantFallback(t, fixture.logs.Bytes())
		})
	}
}

func TestShouldRedactConfig(t *testing.T) {
	var logs bytes.Buffer
	logger := testlogs.NewJSONLogger(&logs, slog.LevelDebug)
	ranges := []netip.Prefix{netip.MustParsePrefix(mocks.PeerRange), netip.MustParsePrefix(mocks.HopRange)}
	config := ratelimit.Config{Store: &mocks.ObservedStore{}, TrustedProxies: ranges, Logger: logger}

	logger.Info("settings", "config", config)

	if logs.Len() == 0 {
		t.Fatal("missing config log")
	}
	testlogs.WantNoSecrets(t, logs.Bytes(), nil, mocks.PeerRange, mocks.HopRange)
}

func TestShouldReportStoreFailures(t *testing.T) {
	for _, row := range []struct {
		name    string
		failure error
		end     func(context.Context) context.Context
	}{
		{"should report failure after disconnect", fmt.Errorf("take: %w", context.DeadlineExceeded), postgresstoretest.Canceled},
		{"should report expired request", context.DeadlineExceeded, postgresstoretest.Expired},
		{"should report cancelled work after deadline", context.Canceled, postgresstoretest.Expired},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newLimitFixture(t)
			fixture.store.Failure = row.failure
			var reports storeReports
			config := fixture.config()
			config.OnError = reports.record
			handler := requireService(t, config).Limit(ratelimit.ActionLogin)(http.HandlerFunc(fixture.next))
			ctx := row.end(context.WithValue(t.Context(), requestKey{}, mocks.Client))
			writer := httptest.NewRecorder()

			handler.ServeHTTP(writer, limitRequest(ctx, mocks.Client))

			fixture.wantBlocked(t, writer, http.StatusInternalServerError, "")
			wantReport(t, fixture.logs.Bytes(), slog.LevelError.String(), failureMessage, mocks.Client)
			reports.wantFailure(t, row.failure)
		})
	}
}

func TestShouldStopBlockedRequests(t *testing.T) {
	for _, row := range []struct {
		name                                                string
		status                                              int
		wait, level, message                                string
		zeroWait, closed, cancelled, callback, wantCallback bool
	}{
		{"should enforce minimum wait", http.StatusTooManyRequests, minimumWait, slog.LevelWarn.String(), limitedMessage, true, false, false, true, false},
		{"should report closed pool", http.StatusInternalServerError, "", slog.LevelError.String(), failureMessage, false, true, false, true, true},
		{"should log closed pool without callback", http.StatusInternalServerError, "", slog.LevelError.String(), failureMessage, false, true, false, false, false},
		{"should suppress cancelled reports", http.StatusInternalServerError, "", "", "", false, false, true, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			fixture := newLimitFixture(t)
			fixture.store.ZeroWait = row.zeroWait
			config := fixture.config()
			config.Limits = map[ratelimit.Action]ratelimit.Limit{ratelimit.ActionLogin: loginOverride()}
			var reports storeReports
			if row.callback {
				config.OnError = reports.record
			}
			if row.closed {
				testlogs.SetDefaultLogger(t, config.Logger)
				config.Logger = nil
				config.Now = nil
			}
			handler := requireService(t, config).Limit(ratelimit.ActionLogin)(http.HandlerFunc(fixture.next))
			forbidden := []string{mocks.Client, loginPrefix + mocks.Client}
			var cause error
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch {
			case row.closed:
				cause = testlocks.ClosePool(t, fixture.pool)
				forbidden = append(forbidden, cause.Error())
			case row.cancelled:
				cancel()
			default:
				requireExhausted(t, handler, 1)
				fixture.calls = 0
				fixture.logs.Reset()
			}
			writer := httptest.NewRecorder()

			handler.ServeHTTP(writer, limitRequest(ctx, mocks.Client))

			fixture.wantBlocked(t, writer, row.status, row.wait)
			wantReport(t, fixture.logs.Bytes(), row.level, row.message, forbidden...)
			if row.wantCallback {
				reports.wantCause(t, cause)
			} else if len(reports.causes) != 0 {
				t.Fatalf("got %d unexpected callbacks", len(reports.causes))
			}
		})
	}
}
