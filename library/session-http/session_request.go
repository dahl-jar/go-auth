package sessionhttp

import (
	"net/http"
	"strings"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
	httprequest "github.com/dahl-jar/go-auth/library/internal/http-request"
	"github.com/dahl-jar/go-auth/library/session"
)

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	Remember   bool   `json:"remember"`
}

func (handlers *Handlers) JSON(method string, next http.Handler) http.Handler {
	handlers.requireBuilt()
	if next == nil {
		panic("sessionhttp: nil next handler")
	}
	return handlers.guard(httprequest.RequireJSON(method, next))
}

func (handlers *Handlers) BodyLimit() int64 {
	handlers.requireBuilt()
	return handlers.config.MaxBodyBytes
}

func (handlers *Handlers) readLogin(writer http.ResponseWriter, request *http.Request) (session.LoginInput, bool) {
	var login loginRequest
	ok, err := httprequest.ReadJSON(writer, request, handlers.BodyLimit(), &login)
	if err != nil {
		handlers.fail(writer, request, loginRoute, err)
		return session.LoginInput{}, false
	}
	if !ok {
		return session.LoginInput{}, false
	}
	if strings.TrimSpace(login.Identifier) == "" || login.Password == "" {
		httpproblem.Write(writer, http.StatusBadRequest, "Malformed request body")
		return session.LoginInput{}, false
	}
	return session.LoginInput{
		Identifier: login.Identifier,
		Password:   login.Password,
		Remember:   login.Remember,
	}, true
}
