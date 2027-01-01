package sessionhttp

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
	"github.com/dahl-jar/go-auth/library/session"
)

const (
	jsonMediaType         = "application/json"
	maxLogoutTokens       = 8
	loginRoute            = "login"
	refreshRoute          = "refresh"
	logoutAllRoute        = "logout_all"
	invalidGrantDetail    = "Invalid credentials"
	unverifiedEmailDetail = "Verify your email to log in"
)

func (handlers *Handlers) Login() http.Handler {
	handlers.requireBuilt()
	login := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		input, ok := handlers.readLogin(writer, request)
		if !ok {
			return
		}
		grant, err := handlers.config.Sessions.Login(request.Context(), input)
		if errors.Is(err, session.ErrInvalidCredentials) {
			httpproblem.Write(writer, http.StatusUnauthorized, invalidGrantDetail)
			return
		}
		if errors.Is(err, session.ErrEmailNotVerified) {
			httpproblem.Write(writer, http.StatusForbidden, unverifiedEmailDetail)
			return
		}
		if err != nil {
			handlers.fail(writer, request, loginRoute, err)
			return
		}
		handlers.writeGrant(writer, grant)
	})
	var limited http.Handler = login
	if handlers.config.LoginLimit != nil {
		limited = handlers.config.LoginLimit(login)
	}
	return handlers.JSON(http.MethodPost, limited)
}

func (handlers *Handlers) Refresh() http.Handler {
	handlers.requireBuilt()
	refresh := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		token, ok := handlers.RefreshToken(request)
		if !ok {
			handlers.rejectRefresh(writer)
			return
		}
		grant, err := handlers.config.Sessions.Refresh(request.Context(), token)
		if errors.Is(err, session.ErrInvalidRefreshToken) {
			handlers.rejectRefresh(writer)
			if hasRevocationFailure(err) {
				handlers.report(request, refreshRoute, err)
			}
			return
		}
		if err != nil {
			handlers.fail(writer, request, refreshRoute, err)
			return
		}
		handlers.writeGrant(writer, grant)
	})
	return handlers.JSON(http.MethodPost, refresh)
}

func (handlers *Handlers) rejectRefresh(writer http.ResponseWriter) {
	handlers.ClearCookies(writer)
	httpproblem.Write(writer, http.StatusUnauthorized, invalidGrantDetail)
}

func hasRevocationFailure(err error) bool {
	_, joined := errors.AsType[interface {
		error
		Unwrap() []error
	}](err)
	return joined
}

func (handlers *Handlers) Logout() http.Handler {
	handlers.requireBuilt()
	logout := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		tokens := make([]string, 0, maxLogoutTokens)
		for _, cookie := range request.CookiesNamed(handlers.config.RefreshCookieName) {
			if cookie.Value == "" || slices.Contains(tokens, cookie.Value) {
				continue
			}
			tokens = append(tokens, cookie.Value)
			if len(tokens) > maxLogoutTokens {
				httpproblem.Write(writer, http.StatusBadRequest, "Too many refresh cookies")
				return
			}
		}
		for _, token := range tokens {
			if err := handlers.config.Sessions.Logout(request.Context(), token); err != nil {
				handlers.fail(writer, request, "logout", err)
				return
			}
		}
		handlers.finishLogout(writer)
	})
	return handlers.JSON(http.MethodPost, logout)
}

func (handlers *Handlers) LogoutAll() http.Handler {
	handlers.requireBuilt()
	logoutAll := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		userID, ok := UserID(request.Context())
		if !ok {
			handlers.fail(writer, request, logoutAllRoute, errors.New("missing user ID after RequireUser"))
			return
		}
		err := handlers.config.Sessions.RevokeAll(request.Context(), userID)
		if err != nil {
			handlers.fail(writer, request, logoutAllRoute, err)
			return
		}
		handlers.finishLogout(writer)
	})
	return handlers.JSON(http.MethodPost, handlers.RequireUser(logoutAll))
}

func (handlers *Handlers) finishLogout(writer http.ResponseWriter) {
	handlers.ClearCookies(writer)
	writer.WriteHeader(http.StatusNoContent)
}

func (handlers *Handlers) writeGrant(writer http.ResponseWriter, grant session.Grant) {
	handlers.setCookies(writer, grant)
	writer.Header().Set(contentTypeHeader, jsonMediaType)
	writer.Header().Set(cacheControlHeader, sessionCachePolicy)
	writer.WriteHeader(http.StatusOK)
	writeCommitted(writer, fmt.Appendf(nil, `{"userId":%d}`, grant.UserID))
}
