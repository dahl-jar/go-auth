# Usage

Each service package has `NewService(Config)`, and each config takes a store from `postgres-store`. Go-auth limits login when you set `LoginLimit` and other [authentication routes](#rate-limits) when you wrap them with `Limit`.

JSON encoding and decoding leave out the secret fields of the library's record types, for example `session.LoginInput`, `session.Grant` and `outbox.Message`. They also leave out `LoginInput.Identifier`, `VerifyInput.Username` and `Message.Recipient`. An application needs its own type for a JSON request or response with these fields.

## Registration

1. `signups.Register(ctx, email)` queues a verification link that works for 24 hours.
2. `verifications.Verify(ctx, verification.VerifyInput{Token: token, Username: username, Password: password})` creates the verified account.

Log an error from a signup or password reset request, also after the client disconnected, and keep it from the client, because it can reveal that an account exists.

## Sessions

`session` issues an access token and a refresh token at login. A session ends 7 days after its last refresh, and by its fixed end: 24 hours after login, or 30 days when remembered. No refresh moves the fixed end, and an access request starts no new 7 days. `session.Config` has `IdleLimit` for the 7 days, `SessionLifetime`, and `RememberedLifetime`. Each accepts up to 30 days, and zero selects the default. `NewService` refuses an access token lifetime as long as `IdleLimit` or longer.

For 10 seconds after rotation, reusing the old refresh token returns the current one if the session is active. After 10 seconds, reusing it revokes all of the user's sessions if that session is active. However, if that session ended or expired, the service refuses the token and keeps the other sessions active. Signing out ends the session's refresh and access tokens immediately, and access tokens stop working when their session expires. The service checks the session in the database on each request.

`Refresh` ignores a cancelled or expired context, meaning a refresh also finishes when the client disconnects. A client that missed its new token gets it by sending the old one again within 10 seconds after rotation. However, later use counts as a replay. The database work of a refresh has a limit of 5 seconds, and `postgres-store` has 5 more to save it. When a limit passes, the error from `Refresh` matches `context.DeadlineExceeded`.

For an existing database, stop every instance, apply [0005_session_id.sql](../library/postgres-store/upgrades/0005_session_id.sql) then [0006_session_expiry.sql](../library/postgres-store/upgrades/0006_session_expiry.sql) after earlier upgrades, and start the new version. An instance from before 0005 that still runs after the upgrade cannot sign users in or replace refresh tokens. An instance that has 0005 but not 0006 creates and refreshes sessions without the 7-day limit. After 0005, older access tokens get HTTP 401, and a refresh gives a new one without signing in again. 0006 signs nobody out, because a session's 7 days start at its next refresh. A custom session store must store the session ID and fixed end (`SessionExpiresAt`), return `SessionExpiresAt`, and write `AccessState` and `IsSessionActive`. An application calling `Issue` itself must pass the session ID.

`session-http` has the HTTP handlers, and the application chooses the paths:

```go
handlers, err := sessionhttp.NewHandlers(sessionhttp.Config{Sessions: sessions, RefreshPath: "/session/"})
if err != nil {
	return err
}
mux.Handle("/login", handlers.Login())
mux.Handle("/session/refresh", handlers.Refresh())
mux.Handle("/session/logout", handlers.Logout())
mux.Handle("/logout-all", handlers.LogoutAll())
mux.Handle("/me", handlers.RequireUser(http.HandlerFunc(currentUser)))
```

When the password matches and the user still needs to verify their email, `handlers.Login()` returns HTTP 403 with the detail `Verify your email to log in`. The user must complete verification before they can sign in.

`OnError` in `session-http` and `rate-limit` gets a context that keeps the request's values and has no cancellation or deadline, meaning database work in it needs its own time limit. Both packages also report an error after the client disconnected, unless the error is the cancelled request itself.

## Accounts

| Call | Result |
|---|---|
| `resets.Request(ctx, email)` | Queues a reset link. |
| `resets.Reset(ctx, reset.Input{Token: token, NewPassword: password})` | Sets the new password and ends all sessions. |
| `changes.Change(ctx, change.Input{UserID: id, CurrentPassword: current, NewPassword: password, RefreshToken: token})` | Sets the new password and ends the other sessions. |
| `deletions.Delete(ctx, deletion.Input{UserID: id, CurrentPassword: current})` | Deletes the account and ends all sessions. |

## Rate limits

For an existing database, apply [0004_rate_limit.sql](../library/postgres-store/upgrades/0004_rate_limit.sql) after earlier upgrades. Before calling `sessionhttp.NewHandlers`, set `LoginLimit` in `sessionhttp.Config` and pass only trusted proxy ranges (`[]netip.Prefix`) to the limiter. Login counts a request after its origin, method and media type checks, and an application applies `Limit` after its own origin and method checks, because a counted request from another site costs the visitor an attempt. With no trusted range, the peer address counts. From a trusted peer, the first `X-Forwarded-For` address from the right that is outside the ranges counts. When a trusted proxy sends no usable `X-Forwarded-For`, the proxy's address counts and the limiter logs a warning with the reason. When attempts run out, the client receives HTTP 429 (`application/problem+json`) with the wait in `Retry-After` rounded up to whole seconds (minimum 1).

```go
store := postgresstore.NewRateLimitStore(pool)
limits, err := ratelimit.NewService(ratelimit.Config{Store: store, TrustedProxies: trustedProxyPrefixes})
if err != nil {
	return err
}
sessionConfig.LoginLimit = limits.Limit(ratelimit.ActionLogin)
mux.Handle("POST /signup", originGuard(limits.Limit(ratelimit.ActionSignup)(signupHandler)))
```

| Action | Default attempts per IPv4 address or IPv6 /64 | Restore one every |
|---|---:|---:|
| `ActionLogin` | 10 | 6 s |
| `ActionSignup` | 5 | 60 s |
| `ActionResend` | 3 | 300 s |
| `ActionVerification` | 5 | 60 s |
| `ActionResetRequest` | 3 | 300 s |
| `ActionResetConfirm` | 5 | 60 s |
| `ActionPasswordChange` | 5 | 60 s |
| `ActionAccountDeletion` | 5 | 60 s |

## Mail

The services queue mail in the `outbox` table. To send it, start `outbox.NewRelay` with the application's `Publisher` and call `Run(ctx)`. The publisher must accept a message more than once, because the relay retries until the message expires.

## Cleanup

Schedule `PurgeExpired(ctx)` of the verification, reset and rate-limit services and `PurgeDeleted(ctx)` of the deletion service.

## Login service

`service/` runs login, refresh, logout and `/me` as one program. Its settings are environment variables, listed in [service_settings.go](../service/internal/settings/service_settings.go), and it names each one that is missing:

```sh
cd service && go run ./cmd/login-service
```
