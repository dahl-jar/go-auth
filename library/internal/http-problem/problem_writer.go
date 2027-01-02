package httpproblem

import (
	"encoding/json"
	"net/http"
)

const (
	challengeHeader     = "WWW-Authenticate"
	sessionChallenge    = "Session"
	blankType           = "about:blank"
	contentTypeHeader   = "Content-Type"
	problemMediaType    = "application/problem+json"
	cacheControlHeader  = "Cache-Control"
	cachePolicy         = "no-store"
	InternalErrorDetail = "An unexpected error occurred"
)

type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func Write(writer http.ResponseWriter, status int, detail string) {
	body := marshalScalarProblem(problem{
		Type:   blankType,
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	})
	header := writer.Header()
	if status == http.StatusUnauthorized {
		header.Set(challengeHeader, sessionChallenge)
	}
	header.Set(contentTypeHeader, problemMediaType)
	header.Set(cacheControlHeader, cachePolicy)
	writer.WriteHeader(status)
	writeCommitted(writer, body)
}

func marshalScalarProblem(details problem) []byte {
	body, _ := json.Marshal(details)
	return body
}

func writeCommitted(writer http.ResponseWriter, body []byte) {
	_, _ = writer.Write(body)
}
