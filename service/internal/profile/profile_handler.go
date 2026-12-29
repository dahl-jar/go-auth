package profile

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	authenticationRequired = `{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication required"}`
	serverFailure          = `{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal server error"}`
)

//go:embed queries/user_profile.sql
var userProfile string

type answer struct {
	Data struct {
		Username      string `json:"username"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"emailVerified"`
	} `json:"data"`
}

func NewHandler(pool *pgxpool.Pool, userID func(context.Context) (int64, bool), logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		ctx := request.Context()
		identifier, found := userID(ctx)
		if !found {
			writeProblem(writer, http.StatusUnauthorized)
			return
		}
		var profile answer
		data := &profile.Data
		err := pool.QueryRow(ctx, userProfile, identifier).Scan(&data.Username, &data.Email, &data.EmailVerified)
		if errors.Is(err, pgx.ErrNoRows) {
			writeProblem(writer, http.StatusUnauthorized)
			return
		}
		if err != nil {
			logger.ErrorContext(ctx, "profile lookup failed", "error", err.Error())
			writeProblem(writer, http.StatusInternalServerError)
			return
		}
		body, err := json.Marshal(profile)
		if err != nil {
			logger.ErrorContext(ctx, "profile write failed", "error", err.Error())
			writeProblem(writer, http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusOK)
		if _, err := writer.Write(body); err != nil {
			logger.ErrorContext(ctx, "profile write failed", "error", err.Error())
		}
	})
}

func writeProblem(writer http.ResponseWriter, status int) {
	header := writer.Header()
	header.Set("Content-Type", "application/problem+json")
	header.Set("Cache-Control", "no-store")
	body := serverFailure
	if status == http.StatusUnauthorized {
		header.Set("WWW-Authenticate", "Session")
		body = authenticationRequired
	}
	writer.WriteHeader(status)
	if _, err := writer.Write([]byte(body)); err != nil {
		return
	}
}
