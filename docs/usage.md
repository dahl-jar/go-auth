# Usage

Each service package has `NewService(Config)`, and each config takes a store from `postgres-store`. Go-auth limits login when you set `LoginLimit` and other [authentication routes](#rate-limits) when you wrap them with `Limit`.

## Registration

1. `signups.Register(ctx, email)` queues a verification link that works for 24 hours.
2. `verifications.Verify(ctx, verification.VerifyInput{Token: token, Username: username, Password: password})` creates the verified account.

## Sessions

`session` issues an access token and a refresh token at login. A session lasts 24 hours, or 30 days when the user asks to be remembered. For 10 seconds after rotation, reusing the old refresh token returns the session's current refresh token if the session is still active. After those 10 seconds, reusing that token revokes all of the user's sessions if that session is still active. However, if that session ended or expired, the service only refuses the token, and the user's other sessions stay active.

Signing out ends the session's refresh token and its access tokens immediately, and an access token also stops working when its session expires. The service checks the session in the database on each request.

For an existing database, stop every running instance, apply [0005_session_id.sql](../library/postgres-store/upgrades/0005_session_id.sql) after earlier upgrades, and start the new version. An old instance that still runs after the upgrade cannot sign users in or replace refresh tokens. After the upgrade, access tokens from an older version get HTTP 401, and a refresh gives a new access token without a new sign-in. An application with its own session store must add the session ID to its rows and write `AccessState` and `IsSessionActive`. An application that calls `Issue` itself must pass the session ID.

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
