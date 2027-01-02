package sessionhttp

import (
	"context"
	"errors"
	"net/http"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
)

const invalidAccessToken = "invalid access token"

type userIDKey struct{}

func (handlers *Handlers) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := handlers.crossOrigin.Check(request); err != nil {
			httpproblem.Write(writer, http.StatusForbidden, "Cross-origin request refused")
			return
		}

		next.ServeHTTP(writer, request)
	})
}

func (handlers *Handlers) RequireUser(next http.Handler) http.Handler {
	handlers.requireBuilt()
	if next == nil {
		panic("sessionhttp: nil next handler")
	}

	return handlers.guard(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		cookies := request.CookiesNamed(handlers.config.AccessCookieName)
		if len(cookies) == 0 {
			handlers.refuseAccess(writer, request, "missing access cookie")
			return
		}
		if len(cookies) > 1 {
			handlers.refuseAccess(writer, request, invalidAccessToken)
			return
		}

		userID, err := handlers.config.Sessions.CheckAccessToken(request.Context(), cookies[0].Value)
		if errors.Is(err, accesstoken.ErrInvalid) {
			handlers.refuseAccess(writer, request, invalidAccessToken)
			return
		}
		if err != nil {
			handlers.fail(writer, request, "require_user", err)
			return
		}

		ctx := context.WithValue(request.Context(), userIDKey{}, userID)
		next.ServeHTTP(writer, request.WithContext(ctx))
	}))
}

func (handlers *Handlers) refuseAccess(writer http.ResponseWriter, request *http.Request, reason string) {
	handlers.config.Logger.DebugContext(request.Context(), "refused request", "reason", reason)
	httpproblem.Write(writer, http.StatusUnauthorized, "Authentication required")
}

func UserID(ctx context.Context) (int64, bool) {
	userID, ok := ctx.Value(userIDKey{}).(int64)
	return userID, ok
}
