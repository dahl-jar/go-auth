package sessionhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/dahl-jar/go-auth/library/session"
)

const (
	allowMethodHeader = "Allow"
	jsonMediaType     = "application/json"
)

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	Remember   bool   `json:"remember"`
}

func requireJSONPost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set(allowMethodHeader, http.MethodPost)
			writeProblem(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		if !requireJSON(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(contentTypeHeader))
	if err != nil || mediaType != jsonMediaType {
		writeProblem(w, http.StatusUnsupportedMediaType, "Unsupported media type")
		return false
	}
	return true
}

func (h *Handlers) readLogin(w http.ResponseWriter, r *http.Request) (session.LoginInput, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.config.MaxBodyBytes))
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		writeProblem(w, http.StatusRequestEntityTooLarge, "Request body too large")
		return session.LoginInput{}, false
	}
	if err != nil {
		h.fail(w, r, loginRoute, err)
		return session.LoginInput{}, false
	}
	input, ok := decodeLogin(body)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "Malformed request body")
	}
	return input, ok
}

func decodeLogin(body []byte) (session.LoginInput, bool) {
	var request loginRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return session.LoginInput{}, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return session.LoginInput{}, false
	}
	if strings.TrimSpace(request.Identifier) == "" || strings.TrimSpace(request.Password) == "" {
		return session.LoginInput{}, false
	}
	return session.LoginInput{
		Identifier: request.Identifier,
		Password:   request.Password,
		Remember:   request.Remember,
	}, true
}
