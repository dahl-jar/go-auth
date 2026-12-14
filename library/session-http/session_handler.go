package sessionhttp

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/dahl-jar/go-auth/library/session"
)

const (
	maxLogoutTokens    = 8
	loginRoute         = "login"
	refreshRoute       = "refresh"
	logoutAllRoute     = "logout_all"
	invalidGrantDetail = "Invalid credentials"
	userIDFormat       = `{"userId":%d}`
)

func (h *Handlers) Login() http.Handler {
	h.requireBuilt()
	login := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input, ok := h.readLogin(w, r)
		if !ok {
			return
		}
		grant, err := h.config.Sessions.Login(r.Context(), input)
		if errors.Is(err, session.ErrInvalidCredentials) || errors.Is(err, session.ErrEmailNotVerified) {
			writeProblem(w, http.StatusUnauthorized, invalidGrantDetail)
			return
		}
		if err != nil {
			h.fail(w, r, loginRoute, err)
			return
		}
		h.writeGrant(w, grant)
	})
	return h.guard(requireJSONPost(login))
}

func (h *Handlers) Refresh() http.Handler {
	h.requireBuilt()
	refresh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies := r.CookiesNamed(h.config.RefreshCookieName)
		if len(cookies) != 1 {
			h.rejectRefresh(w)
			return
		}
		grant, err := h.config.Sessions.Refresh(r.Context(), cookies[0].Value)
		if errors.Is(err, session.ErrInvalidRefreshToken) {
			h.rejectRefresh(w)
			if hasRevocationFailure(err) {
				h.reportAlways(r, refreshRoute, err)
			}
			return
		}
		if err != nil {
			h.fail(w, r, refreshRoute, err)
			return
		}
		h.writeGrant(w, grant)
	})
	return h.guard(requireJSONPost(refresh))
}

func (h *Handlers) rejectRefresh(w http.ResponseWriter) {
	h.clearCookies(w)
	writeProblem(w, http.StatusUnauthorized, invalidGrantDetail)
}

func hasRevocationFailure(err error) bool {
	_, joined := errors.AsType[interface {
		error
		Unwrap() []error
	}](err)
	return joined
}

func (h *Handlers) Logout() http.Handler {
	h.requireBuilt()
	logout := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens := make([]string, 0, maxLogoutTokens)
		for _, cookie := range r.CookiesNamed(h.config.RefreshCookieName) {
			if cookie.Value == "" || slices.Contains(tokens, cookie.Value) {
				continue
			}
			tokens = append(tokens, cookie.Value)
			if len(tokens) > maxLogoutTokens {
				writeProblem(w, http.StatusBadRequest, "Too many refresh cookies")
				return
			}
		}
		for _, token := range tokens {
			if err := h.config.Sessions.Logout(r.Context(), token); err != nil {
				h.fail(w, r, "logout", err)
				return
			}
		}
		h.finishLogout(w)
	})
	return h.guard(requireJSONPost(logout))
}

func (h *Handlers) LogoutAll() http.Handler {
	h.requireBuilt()
	logoutAll := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := UserID(r.Context())
		if !ok {
			h.fail(w, r, logoutAllRoute, errors.New("missing user ID after RequireUser"))
			return
		}
		err := h.config.Sessions.RevokeAll(r.Context(), id)
		if err != nil {
			h.fail(w, r, logoutAllRoute, err)
			return
		}
		h.finishLogout(w)
	})
	return h.guard(requireJSONPost(h.RequireUser(logoutAll)))
}

func (h *Handlers) finishLogout(w http.ResponseWriter) {
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) writeGrant(w http.ResponseWriter, grant session.Grant) {
	h.setCookies(w, grant)
	w.Header().Set(contentTypeHeader, jsonMediaType)
	w.Header().Set(cacheControlHeader, sessionCachePolicy)
	w.WriteHeader(http.StatusOK)
	writeCommitted(w, fmt.Appendf(nil, userIDFormat, grant.UserID))
}
