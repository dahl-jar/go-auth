# Usage

Each service package has `NewService(Config)`, and each config takes a store from `postgres-store`. The application must rate-limit every call that takes a password or an email address.

## Registration

1. `signups.Register(ctx, email)` queues a verification link that works for 24 hours.
2. `verifications.Verify(ctx, verification.VerifyInput{Token: token, Username: username, Password: password})` creates the verified account.

## Sessions

`session` issues an access token and a refresh token at login. A session lasts 24 hours, or 30 days when the user asks to be remembered. Whenever a client reuses an old refresh token, the service revokes all sessions of that user.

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

## Mail

The services queue mail in the `outbox` table. To send it, start `outbox.NewRelay` with the application's `Publisher` and call `Run(ctx)`. The publisher must accept a message more than once, because the relay retries until the message expires.

## Cleanup

Schedule `PurgeExpired(ctx)` of the verification and reset services and `PurgeDeleted(ctx)` of the deletion service.
