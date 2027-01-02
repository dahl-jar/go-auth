package httprequest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"

	httpproblem "github.com/dahl-jar/go-auth/library/internal/http-problem"
)

const (
	sizeDetail        = "Request body too large"
	timeoutDetail     = "Request body timed out"
	malformedDetail   = "Malformed request body"
	jsonMediaType     = "application/json"
	contentTypeHeader = "Content-Type"
	allowHeader       = "Allow"
	methodDetail      = "Method not allowed"
	mediaDetail       = "Unsupported media type"
)

func RequireJSON(method string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != method {
			writer.Header().Set(allowHeader, method)
			httpproblem.Write(writer, http.StatusMethodNotAllowed, methodDetail)
			return
		}
		mediaType, _, err := mime.ParseMediaType(request.Header.Get(contentTypeHeader))
		if err != nil || mediaType != jsonMediaType {
			httpproblem.Write(writer, http.StatusUnsupportedMediaType, mediaDetail)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func ReadJSON(writer http.ResponseWriter, request *http.Request, limit int64, target any) (bool, error) {
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, limit))
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		httpproblem.Write(writer, http.StatusRequestEntityTooLarge, sizeDetail)
		return false, nil
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		httpproblem.Write(writer, http.StatusRequestTimeout, timeoutDetail)
		return false, nil
	}
	if err != nil {
		if request.Context().Err() == context.Canceled {
			return false, nil
		}
		return false, err
	}
	if !decodeObject(body, target) {
		httpproblem.Write(writer, http.StatusBadRequest, malformedDetail)
		return false, nil
	}
	return true, nil
}

func decodeObject(body []byte, target any) bool {
	body = bytes.TrimLeft(body, " \t\r\n")
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}
