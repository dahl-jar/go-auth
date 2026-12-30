# Usage

## Login service

The login service runs login, refresh, logout and `/me` as one program. Set the environment variables from [service_settings.go](../service/internal/settings/service_settings.go) and start it:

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

For signup, password and account deletion routes, call the services in `registration` and `credentials`, and wrap each route with `limits.Limit`. These services queue their mail, which `outbox.NewRelay` sends after the application calls `Run(ctx)`.

Schedule the `PurgeExpired` and `PurgeDeleted` calls of the services, otherwise expired rows stay in the database.
