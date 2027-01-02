package accounthttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/dahl-jar/go-auth/library/credentials"
	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
	"github.com/dahl-jar/go-auth/library/registration"

	"github.com/dahl-jar/go-auth/library/credentials/change"
	"github.com/dahl-jar/go-auth/library/credentials/deletion"
	"github.com/dahl-jar/go-auth/library/credentials/reset"
	"github.com/dahl-jar/go-auth/library/password"
	ratelimit "github.com/dahl-jar/go-auth/library/rate-limit"
	"github.com/dahl-jar/go-auth/library/registration/signup"
	"github.com/dahl-jar/go-auth/library/registration/verification"
	sessionhttp "github.com/dahl-jar/go-auth/library/session-http"
)

type Config struct {
	Sessions     *sessionhttp.Handlers
	Limits       *ratelimit.Service
	Signup       *signup.Service
	Verification *verification.Service
	Reset        *reset.Service
	Change       *change.Service
	Deletion     *deletion.Service
	Policy       *password.Policy
	Logger       *slog.Logger
	OnError      func(context.Context, error)
}

type Handlers struct {
	config Config
}

type emailRequest struct {
	Email string `json:"email"`
}

type verifyRequest struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type resetRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

type changeRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type deleteRequest struct {
	CurrentPassword string `json:"currentPassword"`
}

func NewHandlers(config Config) (*Handlers, error) {
	if config.Sessions == nil || config.Limits == nil || config.Signup == nil || config.Verification == nil ||
		config.Reset == nil || config.Change == nil || config.Deletion == nil || config.Policy.MinLength() == 0 {
		return nil, errors.New("accounthttp: missing account dependency")
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Handlers{config: config}, nil
}

func (handlers *Handlers) route(method string, action ratelimit.Action, next http.Handler) http.Handler {
	return handlers.config.Sessions.JSON(method, handlers.config.Limits.Limit(action)(next))
}

func (handlers *Handlers) Register() http.Handler {
	return handlers.mail(ratelimit.ActionSignup, handlers.config.Signup.Register)
}

func (handlers *Handlers) ForgotPassword() http.Handler {
	return handlers.mail(ratelimit.ActionResetRequest, handlers.config.Reset.Request)
}

func (handlers *Handlers) mail(action ratelimit.Action, send func(context.Context, string) error) http.Handler {
	return handlers.route(http.MethodPost, action, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var input emailRequest
		if !handlers.read(writer, request, action, &input) {
			return
		}
		err := send(request.Context(), input.Email)
		if errors.Is(err, registration.ErrInvalidEmail) || errors.Is(err, credentials.ErrInvalidEmail) {
			handlers.reject(writer, request, action, err)
			return
		}
		if err != nil {
			handlers.report(request, action, err)
		}
		if request.Context().Err() != context.Canceled {
			writer.WriteHeader(http.StatusNoContent)
		}
	}))
}

func (handlers *Handlers) VerifyEmail() http.Handler {
	const action = ratelimit.ActionVerification
	return handlers.route(http.MethodPost, action, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var input verifyRequest
		if !handlers.read(writer, request, action, &input) {
			return
		}
		err := handlers.config.Verification.Verify(request.Context(), verification.VerifyInput{
			Token: input.Token, Username: input.Username, Password: input.Password,
		})
		if err != nil {
			handlers.reject(writer, request, action, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
}

func (handlers *Handlers) ResetPassword() http.Handler {
	const action = ratelimit.ActionResetConfirm
	return handlers.route(http.MethodPost, action, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var input resetRequest
		if !handlers.read(writer, request, action, &input) {
			return
		}
		err := handlers.config.Reset.Reset(request.Context(), reset.Input{Token: input.Token, NewPassword: input.NewPassword})
		if err != nil {
			handlers.reject(writer, request, action, err)
			return
		}
		handlers.config.Sessions.ClearCookies(writer)
		writer.WriteHeader(http.StatusNoContent)
	}))
}

func (handlers *Handlers) ChangePassword() http.Handler {
	const action = ratelimit.ActionPasswordChange
	sessions := handlers.config.Sessions
	next := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		userID, authenticated := sessionhttp.UserID(request.Context())
		refresh, ok := sessions.RefreshToken(request)
		if !authenticated || !ok || refresh == "" {
			httpproblem.Write(writer, http.StatusUnauthorized, authDetail)
			return
		}
		var input changeRequest
		if !handlers.read(writer, request, action, &input) {
			return
		}
		err := handlers.config.Change.Change(request.Context(), change.Input{
			UserID: userID, RefreshToken: refresh,
			CurrentPassword: input.CurrentPassword, NewPassword: input.NewPassword,
		})
		if err != nil {
			handlers.reject(writer, request, action, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})
	return handlers.route(http.MethodPut, action, sessions.RequireUser(next))
}

func (handlers *Handlers) DeleteAccount() http.Handler {
	const action = ratelimit.ActionAccountDeletion
	sessions := handlers.config.Sessions
	next := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		userID, ok := sessionhttp.UserID(request.Context())
		if !ok {
			httpproblem.Write(writer, http.StatusUnauthorized, authDetail)
			return
		}
		var input deleteRequest
		if !handlers.read(writer, request, action, &input) {
			return
		}
		err := handlers.config.Deletion.Delete(request.Context(), deletion.Input{UserID: userID, CurrentPassword: input.CurrentPassword})
		if err != nil {
			handlers.reject(writer, request, action, err)
			return
		}
		sessions.ClearCookies(writer)
		writer.WriteHeader(http.StatusNoContent)
	})
	return handlers.route(http.MethodDelete, action, sessions.RequireUser(next))
}
