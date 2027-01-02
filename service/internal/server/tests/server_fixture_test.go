package servertests

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dahl-jar/go-auth/library/password"
	postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

	"github.com/dahl-jar/go-auth/service/internal/server"
	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const requestTimeout = 15 * time.Second

type fixture struct {
	pool         *pgxpool.Pool
	app, metrics string
	cancel       context.CancelFunc
	finish       func(*testing.T)
	result       func() error
	stopped      <-chan struct{}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func specialPassword(t *testing.T, pool *pgxpool.Pool) settings.Config {
	t.Helper()
	connection := pool.Config().ConnConfig
	role := "login_" + rand.Text()
	identifier := pgx.Identifier{role}.Sanitize()
	secret := rand.Text() + "@:/?#% "
	admin, err := pgx.Connect(t.Context(), os.Getenv("TEST_DATABASE_URL"))
	must(t, err)
	t.Cleanup(func() { must(t, admin.Close(context.Background())) })
	_, err = admin.Exec(t.Context(), "CREATE ROLE "+identifier+" LOGIN PASSWORD '"+secret+"'")
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		_, err := admin.Exec(ctx, "DROP ROLE "+identifier)
		must(t, err)
	})
	return settings.Config{DBHost: connection.Host, DBPort: connection.Port, DBName: connection.Database, DBUsername: role, DBPassword: secret, DBSSLMode: "disable", DBMaxConnections: 1}
}

func listener(t *testing.T) net.Listener {
	t.Helper()
	var config net.ListenConfig
	socket, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	must(t, err)
	return socket
}

func start(t *testing.T) *fixture {
	t.Helper()
	return startWithMail(t, nil, 0)
}

func startWithMail(t *testing.T, transport http.RoundTripper, interval time.Duration) *fixture {
	t.Helper()
	pool := postgresstoretest.NewPool(t)
	config := settings.Config{
		MailProvider: settings.Log, MailFrom: "mail@example.test", AppName: "Site", AppBaseURL: "https://example.test",
		TokenSealKey: make([]byte, 32), PasswordMinLength: 8, DeletionGracePeriod: 720 * time.Hour,
		JWTSecret: []byte(rand.Text() + rand.Text()), TokenHashKey: []byte(rand.Text() + rand.Text()),
		JWTIssuer: "issuer", JWTAudience: "audience", AccessTokenLifetime: time.Minute,
		PasswordHash: "bcrypt", PasswordChecksAtOnce: 1, RoutePrefix: "/accounts",
		FrontendOrigins: []string{"https://example.test"}, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, VisitorAddressHeader: "Cf-Connecting-Ip",
	}
	rand.Read(config.TokenSealKey)
	if transport != nil {
		config.MailProvider = settings.Resend
		config.ResendAPIKey = []byte(rand.Text())
	}
	service, err := server.New(config, pool, slog.New(slog.DiscardHandler), transport, interval)
	must(t, err)
	app, metrics := listener(t), listener(t)
	ctx, cancel := context.WithCancel(t.Context())
	var serveErr error
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		serveErr = service.Serve(ctx, app, metrics)
	}()
	result := func() error {
		select {
		case <-stopped:
			return serveErr
		case <-time.After(requestTimeout):
			return fmt.Errorf("server did not stop within %s", requestTimeout)
		}
	}
	finish := func(t *testing.T) { t.Helper(); cancel(); must(t, result()) }
	t.Cleanup(func() { finish(t) })
	return &fixture{pool: pool, app: "http://" + app.Addr().String(), metrics: "http://" + metrics.Addr().String(), cancel: cancel, finish: finish, result: result, stopped: stopped}
}

func (fixture *fixture) running() bool {
	select {
	case <-fixture.stopped:
		return false
	default:
		return true
	}
}

func (fixture *fixture) accountRequest(t *testing.T, method, route, body string, cookies []*http.Cookie) *http.Request {
	t.Helper()
	var payload io.Reader
	if body != "" {
		payload = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, fixture.app+route, payload)
	must(t, err)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		if cookieMatchesPath(cookie.Path, route) {
			request.AddCookie(cookie)
		}
	}
	return request
}

func cookieMatchesPath(cookiePath, route string) bool {
	return cookiePath == "/" || route == cookiePath || strings.HasPrefix(route, cookiePath+"/")
}

type reply struct {
	status  int
	body    string
	allow   string
	cookies []*http.Cookie
	err     error
}

func send(request *http.Request) reply {
	client := http.Client{Timeout: requestTimeout}
	response, err := client.Do(request)
	if err != nil {
		return reply{err: err}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return reply{status: response.StatusCode, body: string(body), allow: response.Header.Get("Allow"), cookies: response.Cookies(), err: err}
}

func get(t *testing.T, address string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	must(t, err)
	response := send(request)
	must(t, response.err)
	return response.status, response.body
}

func wantStatus(t *testing.T, status, expected int) {
	t.Helper()
	if status != expected {
		t.Fatalf("status = %d, want %d", status, expected)
	}
}

func (fixture *fixture) wantProbes(t *testing.T, expected int) {
	t.Helper()
	health, _ := get(t, fixture.app+"/healthz")
	ready, _ := get(t, fixture.app+"/readyz")
	wantStatus(t, health, http.StatusOK)
	wantStatus(t, ready, expected)
}

func loginRequest(t *testing.T, address, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, strings.NewReader(body))
	must(t, err)
	request.Header.Set("Content-Type", "application/json")
	return request
}

func login(t *testing.T, address, visitor, forwarded string) int {
	t.Helper()
	request := loginRequest(t, address, "{}")
	request.Header.Set("CF-Connecting-IP", visitor)
	if forwarded != "" {
		request.Header.Set("X-Forwarded-For", forwarded)
	}
	response := send(request)
	must(t, response.err)
	return response.status
}

func (fixture *fixture) readProfile(t *testing.T, cookies []*http.Cookie) reply {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fixture.app+"/accounts/profile", nil)
	must(t, err)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := send(request)
	must(t, response.err)
	return response
}

func (fixture *fixture) addUser(t *testing.T) (int64, string) {
	t.Helper()
	hasher, err := password.NewHasher(password.Config{WriteBcrypt: true})
	must(t, err)
	secret := rand.Text()
	hash, err := hasher.Hash(t.Context(), secret)
	must(t, err)
	userID := postgresstoretest.InsertUser(t, fixture.pool, postgresstoretest.User{Username: "user", Email: "user@example.test", PasswordHash: hash, EmailVerified: true})
	return userID, fmt.Sprintf(`{"identifier":"user","password":%q}`, secret)
}

func (fixture *fixture) blockLogin(t *testing.T) (int64, func(), <-chan reply) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	userID, credentials := fixture.addUser(t)
	transaction, err := fixture.pool.Begin(ctx)
	must(t, err)
	release := sync.OnceFunc(func() { must(t, transaction.Rollback(context.Background())) })
	t.Cleanup(release)
	_, err = transaction.Exec(ctx, "SELECT user_id FROM app_user WHERE user_id=$1 FOR UPDATE", userID)
	must(t, err)
	request := loginRequest(t, fixture.app+"/accounts/login", credentials)
	response := make(chan reply, 1)
	go func() { response <- send(request) }()
	waitForLogin(t, ctx, transaction)
	return userID, release, response
}

func waitForLogin(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		var blocked bool
		err := transaction.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&blocked)
		must(t, err)
		if blocked {
			return
		}
	}
}

func waitForClose(t *testing.T, address string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), requestTimeout)
	defer cancel()
	var dialer net.Dialer
	for {
		connection, err := dialer.DialContext(ctx, "tcp", strings.TrimPrefix(address, "http://"))
		if err != nil {
			must(t, ctx.Err())
			return
		}
		must(t, connection.Close())
	}
}
