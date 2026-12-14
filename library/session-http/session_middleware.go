package sessionhttp

import (
	"context"
	"errors"
	"net/http"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
)

const (
	authenticationRequired = "Authentication required"
	refusedRequest         = "refused request"
	refusalReason          = "reason"
)

type userIDKey struct{}

func (h *Handlers) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.crossOrigin.Check(r); err != nil {
			writeProblem(w, http.StatusForbidden, "Cross-origin request refused")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (h *Handlers) RequireUser(next http.Handler) http.Handler {
	h.requireBuilt()
	if next == nil {
		panic("sessionhttp: nil next handler")
	}

	return h.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(h.config.AccessCookieName)
		if err != nil {
			h.config.Logger.DebugContext(r.Context(), refusedRequest, refusalReason, "missing access cookie")
			writeProblem(w, http.StatusUnauthorized, authenticationRequired)
			return
		}

		userID, err := h.config.Sessions.CheckAccessToken(r.Context(), cookie.Value)
		if errors.Is(err, accesstoken.ErrInvalid) {
			h.config.Logger.DebugContext(r.Context(), refusedRequest, refusalReason, "invalid access token")
			writeProblem(w, http.StatusUnauthorized, authenticationRequired)
			return
		}
		if err != nil {
			h.fail(w, r, "require_user", err)
			return
		}

		ctx := context.WithValue(r.Context(), userIDKey{}, userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	}))
}

func UserID(ctx context.Context) (int64, bool) {
	userID, ok := ctx.Value(userIDKey{}).(int64)
	return userID, ok
}
