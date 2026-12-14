package sessionhttp

import (
	"context"
	"errors"
	"net/http"

	accesstoken "github.com/dahl-jar/go-auth/library/access-token"
)

const (
	refusalReason      = "reason"
	invalidAccessToken = "invalid access token"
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
		cookies := r.CookiesNamed(h.config.AccessCookieName)
		if len(cookies) == 0 {
			h.refuseAccess(w, r, "missing access cookie")
			return
		}
		if len(cookies) > 1 {
			h.refuseAccess(w, r, invalidAccessToken)
			return
		}

		userID, err := h.config.Sessions.CheckAccessToken(r.Context(), cookies[0].Value)
		if errors.Is(err, accesstoken.ErrInvalid) {
			h.refuseAccess(w, r, invalidAccessToken)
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

func (h *Handlers) refuseAccess(w http.ResponseWriter, r *http.Request, reason string) {
	h.config.Logger.DebugContext(r.Context(), "refused request", refusalReason, reason)
	writeProblem(w, http.StatusUnauthorized, "Authentication required")
}

func UserID(ctx context.Context) (int64, bool) {
	userID, ok := ctx.Value(userIDKey{}).(int64)
	return userID, ok
}
