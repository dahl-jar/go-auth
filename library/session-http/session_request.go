package sessionhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"

	"github.com/dahl-jar/go-auth/library/session"
)

const jsonMediaType = "application/json"

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	Remember   bool   `json:"remember"`
}

func requireJSONPost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodPost)
			writeProblem(writer, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		if !requireJSON(writer, request) {
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func requireJSON(writer http.ResponseWriter, request *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get(contentTypeHeader))
	if err != nil || mediaType != jsonMediaType {
		writeProblem(writer, http.StatusUnsupportedMediaType, "Unsupported media type")
		return false
	}
	return true
}

func (handlers *Handlers) readLogin(writer http.ResponseWriter, request *http.Request) (session.LoginInput, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, handlers.config.MaxBodyBytes))
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		writeProblem(writer, http.StatusRequestEntityTooLarge, "Request body too large")
		return session.LoginInput{}, false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		writeProblem(writer, http.StatusRequestTimeout, "Request body timed out")
		return session.LoginInput{}, false
	}
	if err != nil {
		if request.Context().Err() != context.Canceled {
			handlers.fail(writer, request, loginRoute, err)
		}
		return session.LoginInput{}, false
	}
	input, ok := decodeLogin(body)
	if !ok {
		writeProblem(writer, http.StatusBadRequest, "Malformed request body")
	}
	return input, ok
}

func decodeLogin(body []byte) (session.LoginInput, bool) {
	var login loginRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&login); err != nil {
		return session.LoginInput{}, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return session.LoginInput{}, false
	}
	if strings.TrimSpace(login.Identifier) == "" || login.Password == "" {
		return session.LoginInput{}, false
	}
	return session.LoginInput{
		Identifier: login.Identifier,
		Password:   login.Password,
		Remember:   login.Remember,
	}, true
}
