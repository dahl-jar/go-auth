package middlewaretests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/dahl-jar/go-auth/service/internal/middleware"
)

const (
	requestHeader = "X-Request-Id"
	privateValue  = "private-test-value"
)

type (
	requestKey   struct{}
	traceHandler struct{ slog.Handler }
)

func (handler traceHandler) Handle(ctx context.Context, record slog.Record) error {
	if identifier, found := ctx.Value(requestKey{}).(string); found {
		record.AddAttrs(slog.String("requestId", identifier))
	}
	return handler.Handler.Handle(ctx, record)
}

type observation struct {
	route, method string
	status        int
	duration      time.Duration
}

type traceFixture struct {
	*httptest.ResponseRecorder
	logs         bytes.Buffer
	observations []observation
}

func (fixture *traceFixture) serve(request *http.Request, next http.Handler) {
	fixture.ResponseRecorder = httptest.NewRecorder()
	logger := slog.New(traceHandler{slog.NewJSONHandler(&fixture.logs, nil)})
	observe := func(route, method string, status int, duration time.Duration) {
		fixture.observations = append(fixture.observations, observation{route, method, status, duration})
	}
	withID := func(ctx context.Context, identifier string) context.Context {
		return context.WithValue(ctx, requestKey{}, identifier)
	}
	browser := middleware.SecurityHeaders(middleware.CrossOrigin([]string{frontend})(next))
	access := middleware.AccessLog(logger, observe)(browser)
	middleware.Recover(logger)(middleware.RequestID(withID)(access)).ServeHTTP(fixture, request)
}

func TestShouldTraceFailedRequests(t *testing.T) {
	boundary := strings.Repeat("Az9-", 16)
	routes := http.NewServeMux()
	routes.HandleFunc("POST /login", rateLimited)
	for _, input := range []struct {
		name, method, path string
		identifiers        []string
		route, label       string
		status             int
	}{
		{"should keep valid request ID", http.MethodPost, "/login", []string{boundary}, "/login", "POST", 429},
		{"should replace oversized request ID", http.MethodPost, "/login", []string{boundary + "x"}, "/login", "POST", 429},
		{"should replace malformed request ID", http.MethodPost, "/login", []string{"bad!"}, "/login", "POST", 429},
		{"should replace multiple request IDs", http.MethodPost, "/login", []string{"one", "two"}, "/login", "POST", 429},
		{"should hide unknown path", http.MethodGet, "/" + privateValue, nil, "unknown", "GET", 404},
		{"should keep PUT method label", http.MethodPut, "/login", nil, "unknown", "PUT", 405},
		{"should keep DELETE method label", http.MethodDelete, "/login", nil, "unknown", "DELETE", 405},
		{"should group unknown methods as OTHER", privateValue, "/login", nil, "unknown", "OTHER", 405},
	} {
		t.Run(input.name, func(t *testing.T) {
			var fixture traceFixture
			request := httptest.NewRequestWithContext(t.Context(), input.method, input.path+"?key="+privateValue, nil)
			request.Header[requestHeader] = input.identifiers
			request.AddCookie(&http.Cookie{Name: "session", Value: privateValue})

			fixture.serve(request, routes)

			identifier := fixture.Header().Get(requestHeader)

			if len(input.identifiers) == 1 && input.identifiers[0] == boundary {
				if identifier != boundary {
					t.Errorf("changed valid ID to %q", identifier)
				}
			} else if _, err := uuid.Parse(identifier); err != nil {
				t.Errorf("replacement ID %q: %v", identifier, err)
			}
			fixture.wantTrace(t, input.route, input.label, input.status)
		})
	}
}

func TestShouldHidePanicDetails(t *testing.T) {
	var fixture traceFixture
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/profile", nil)
	request.Header.Set("Origin", frontend)
	endpoint := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Set-Cookie", privateValue)
		writer.Header().Set("Content-Length", "10")
		writer.Header().Set("Content-Encoding", "gzip")
		panic(privateValue)
	})

	fixture.serve(request, endpoint)

	fixture.wantTrace(t, "unknown", "GET", 500)
	wantSecurityHeaders(t, fixture.Header())
	wantHeaders(t, fixture.Header(), map[string]string{"Access-Control-Allow-Origin": frontend, "Cache-Control": "no-store", "Content-Type": "application/problem+json", "Set-Cookie": "", "Content-Length": "", "Content-Encoding": ""})
	if fixture.Body.String() != `{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal server error"}` {
		t.Errorf("panic body: %s", fixture.Body)
	}
	lines := strings.Split(strings.TrimSpace(fixture.logs.String()), "\n")

	if len(lines) != 2 {
		t.Fatalf("panic records: %s", fixture.logs.String())
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &record); err != nil {
		t.Fatal(err)
	}

	if record["msg"] != "request panicked" || record["requestId"] != fixture.Header().Get(requestHeader) {
		t.Errorf("panic record: %v", record)
	}
}

func TestShouldKeepCommittedAnswers(t *testing.T) {
	var fixture traceFixture
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/profile", nil)
	endpoint := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
		writer.Write([]byte("accepted"))
		panic(privateValue)
	})

	failure := catchPanic(func() { fixture.serve(request, endpoint) })

	abort, _ := failure.(error)

	if !errors.Is(abort, http.ErrAbortHandler) || fixture.Body.String() != "accepted" {
		t.Errorf("panic %v, body %q", failure, fixture.Body)
	}
	fixture.wantTrace(t, "unknown", "GET", 202)
}

func catchPanic(run func()) (failure any) {
	defer func() { failure = recover() }()
	run()
	return nil
}

func (fixture *traceFixture) wantTrace(t *testing.T, route, method string, status int) {
	t.Helper()
	if fixture.Code != status || len(fixture.observations) != 1 {
		t.Fatalf("response %d, observations %v", fixture.Code, fixture.observations)
	}
	observed := fixture.observations[0]

	if observed.route != route || observed.method != method || observed.status != status {
		t.Errorf("observation: %+v, want %s %s %d", observed, method, route, status)
	}
	fixture.wantAccessLog(t, observation{route, method, status, observed.duration})
}

func (fixture *traceFixture) wantAccessLog(t *testing.T, observed observation) {
	t.Helper()
	if strings.Contains(fixture.logs.String(), privateValue) {
		t.Fatal("private request data in log")
	}
	var record map[string]any
	if err := json.NewDecoder(bytes.NewReader(fixture.logs.Bytes())).Decode(&record); err != nil {
		t.Fatal(err)
	}

	if record["msg"] != "request finished" || record["requestId"] != fixture.Header().Get(requestHeader) || record["durationSeconds"] != observed.duration.Seconds() || record["route"] != observed.route || record["method"] != observed.method || record["status"] != float64(observed.status) {
		t.Errorf("access record: %v, observation: %+v", record, observed)
	}
}
