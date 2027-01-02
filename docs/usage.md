# Usage

## Login service

The login service handles session and account routes. Set the environment variables from [service/internal/settings](../service/internal/settings) and start it:

```sh
cd service && go run ./cmd/login-service
```

## Library

Each service package has `NewService(Config)`, which takes a store from `postgres-store`. To add login to an application, create the services and mount the handlers:

```go
sessions, err := session.NewService(session.Config{
	Store: postgresstore.New(pool), Passwords: passwords, AccessTokens: issuer, TokenHashKey: tokenHashKey,
})
if err != nil {
	return err
}
limits, err := ratelimit.NewService(ratelimit.Config{
	Store: postgresstore.NewRateLimitStore(pool), TrustedProxies: proxies,
})
if err != nil {
	return err
}
handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{
	Sessions: sessions, RefreshPath: "/session/", LoginLimit: limits.Limit(ratelimit.ActionLogin),
})
if err != nil {
	return err
}
mux.Handle("/login", handlers.Login())
mux.Handle("/session/refresh", handlers.Refresh())
mux.Handle("/session/logout", handlers.Logout())
mux.Handle("/me", handlers.RequireUser(currentUser))
```

Use `account-http` with `session-http` and the limiter. Include the password route in `RefreshPath`. Run the outbox relay to send mail.

Schedule the `PurgeExpired` and `PurgeDeleted` calls of the services, otherwise expired rows stay in the database.
