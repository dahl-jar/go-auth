package accounthttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/dahl-jar/go-auth/library/credentials"
	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
	httprequest "github.com/dahl-jar/go-auth/library/internal/http-request"
	"github.com/dahl-jar/go-auth/library/password"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/registration"
)

const (
	linkDetail     = "Invalid or expired link"
	takenDetail    = "Username already taken"
	currentDetail  = "Current password is incorrect"
	sameDetail     = "New password must differ from the current password"
	commonDetail   = "Password is too common"
	shortFormat    = "Password must be at least %d characters"
	bcryptDetail   = "Password exceeds 72-byte limit"
	usernameDetail = "Username must be 3 to 50 letters, digits, dots, underscores or hyphens"
	longDetail     = "Password is too long"
	emailDetail    = "Invalid email address"
	authDetail     = "Authentication required"
	requestFailure = "request failed"
	actionKey      = "action"
)

func (handlers *Handlers) read(writer http.ResponseWriter, request *http.Request, action ratelimit.Action, target any) bool {
	ok, err := httprequest.ReadJSON(writer, request, handlers.config.Sessions.BodyLimit(), target)
	if err != nil {
		handlers.reject(writer, request, action, err)
		return false
	}
	return ok
}

func (handlers *Handlers) problem(err error) (int, string) {
	switch {
	case errors.Is(err, registration.ErrInvalidToken), errors.Is(err, credentials.ErrInvalidToken):
		return http.StatusBadRequest, linkDetail
	case errors.Is(err, registration.ErrUsernameTaken):
		return http.StatusConflict, takenDetail
	default:
		return handlers.credentialProblem(err)
	}
}

func (handlers *Handlers) credentialProblem(err error) (int, string) {
	switch {
	case errors.Is(err, credentials.ErrWrongPassword):
		return http.StatusBadRequest, currentDetail
	case errors.Is(err, credentials.ErrSamePassword):
		return http.StatusBadRequest, sameDetail
	case errors.Is(err, password.ErrCommon):
		return http.StatusBadRequest, commonDetail
	case errors.Is(err, password.ErrTooShort):
		return http.StatusBadRequest, fmt.Sprintf(shortFormat, handlers.config.Policy.MinLength())
	case errors.Is(err, password.ErrTooLong):
		return http.StatusBadRequest, bcryptDetail
	case errors.Is(err, registration.ErrInvalidUsername):
		return http.StatusBadRequest, usernameDetail
	case errors.Is(err, password.ErrOverMaxLength):
		return http.StatusBadRequest, longDetail
	case errors.Is(err, registration.ErrInvalidEmail), errors.Is(err, credentials.ErrInvalidEmail):
		return http.StatusBadRequest, emailDetail
	case errors.Is(err, credentials.ErrUserNotFound):
		return http.StatusUnauthorized, authDetail
	default:
		return http.StatusInternalServerError, httpproblem.InternalErrorDetail
	}
}

func (handlers *Handlers) reject(writer http.ResponseWriter, request *http.Request, action ratelimit.Action, err error) {
	status, detail := handlers.problem(err)
	if status == http.StatusInternalServerError {
		handlers.report(request, action, err)
	}
	if request.Context().Err() != context.Canceled {
		httpproblem.Write(writer, status, detail)
	}
}

func (handlers *Handlers) report(request *http.Request, action ratelimit.Action, err error) {
	if request.Context().Err() == context.Canceled && errors.Is(err, context.Canceled) {
		return
	}
	ctx := context.WithoutCancel(request.Context())
	handlers.config.Logger.ErrorContext(ctx, requestFailure, actionKey, string(action))
	if handlers.config.OnError != nil {
		handlers.config.OnError(ctx, err)
	}
}
