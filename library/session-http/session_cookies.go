package sessionhttp

import (
	"net/http"

	"github.com/dahl-jar/go-auth/library/session"
)

const deleteCookieAge = -1

func (h *Handlers) cookie(name, path string) *http.Cookie {
	c := &http.Cookie{Name: name, Path: path, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if h.config.SameSite == http.SameSiteLaxMode {
		c.SameSite = http.SameSiteLaxMode
	}
	return c
}

func (h *Handlers) cookies() (access, refresh *http.Cookie) {
	return h.cookie(h.config.AccessCookieName, "/"), h.cookie(h.config.RefreshCookieName, h.config.RefreshPath)
}

func (h *Handlers) setCookies(w http.ResponseWriter, grant session.Grant) {
	access, refresh := h.cookies()
	access.Value = grant.AccessToken
	refresh.Value = grant.RefreshToken
	if grant.Persistent {
		access.Expires = grant.RefreshExpiresAt
		refresh.Expires = grant.RefreshExpiresAt
	}
	http.SetCookie(w, access)
	http.SetCookie(w, refresh)
}

func (h *Handlers) clearCookies(w http.ResponseWriter) {
	access, refresh := h.cookies()
	access.MaxAge = deleteCookieAge
	refresh.MaxAge = deleteCookieAge
	http.SetCookie(w, access)
	http.SetCookie(w, refresh)
}
