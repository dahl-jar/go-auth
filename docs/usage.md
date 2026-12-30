# Usage

## Login service

The login service runs login, refresh, logout and the profile of the signed-in user as one program. Set the environment variables from [service/internal/settings](../service/internal/settings) and start it:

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

For signup, password and account deletion routes, call the services in `registration` and `credentials`, and wrap each handler with `limits.Limit` after the origin and method checks. These services queue their mail, which `outbox.NewRelay` sends after the application calls `Run(ctx)`.

Signup and password reset requests must give the client the same answer whether or not the account exists, because an error from these services can reveal it. Log the error on the server.

Schedule the `PurgeExpired` and `PurgeDeleted` calls of the services, otherwise expired rows stay in the database.
