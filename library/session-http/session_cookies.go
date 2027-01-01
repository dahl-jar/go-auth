package sessionhttp

import (
	"net/http"

	"github.com/dahl-jar/go-auth/library/session"
)

const deleteCookieAge = -1

func (handlers *Handlers) cookie(name, path string) *http.Cookie {
	cookie := &http.Cookie{Name: name, Path: path, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if handlers.config.SameSite == http.SameSiteLaxMode {
		cookie.SameSite = http.SameSiteLaxMode
	}
	return cookie
}

func (handlers *Handlers) cookies() (access, refresh *http.Cookie) {
	access = handlers.cookie(handlers.config.AccessCookieName, "/")
	refresh = handlers.cookie(handlers.config.RefreshCookieName, handlers.config.RefreshPath)
	return access, refresh
}

func (handlers *Handlers) setCookies(writer http.ResponseWriter, grant session.Grant) {
	access, refresh := handlers.cookies()
	access.Value = grant.AccessToken
	refresh.Value = grant.RefreshToken
	if grant.Persistent {
		access.Expires = grant.RefreshExpiresAt
		refresh.Expires = grant.RefreshExpiresAt
	}
	http.SetCookie(writer, access)
	http.SetCookie(writer, refresh)
}

func (handlers *Handlers) ClearCookies(writer http.ResponseWriter) {
	handlers.requireBuilt()
	access, refresh := handlers.cookies()
	access.MaxAge = deleteCookieAge
	refresh.MaxAge = deleteCookieAge
	http.SetCookie(writer, access)
	http.SetCookie(writer, refresh)
}

func (handlers *Handlers) RefreshToken(request *http.Request) (string, bool) {
	handlers.requireBuilt()
	cookies := request.CookiesNamed(handlers.config.RefreshCookieName)
	if len(cookies) != 1 {
		return "", false
	}
	return cookies[0].Value, true
}
