package accountmail

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"time"

	"github.com/dahl-jar/go-auth/library/outbox"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

const (
	resendURL      = "https://api.resend.com/emails"
	keyPrefix      = "go-auth-"
	dialTimeout    = 5 * time.Second
	PublishTimeout = 10 * time.Second
	maxAnswerBytes = 64 << 10
	keyConflict    = "invalid_idempotent_request"
)

var errUnavailable = errors.New("mail provider unavailable")

type Publisher struct {
	config settings.Config
	logger *slog.Logger
	client *http.Client
	failed func()
}

func New(config settings.Config, logger *slog.Logger, transport http.RoundTripper, failed func()) *Publisher {
	if transport == nil {
		standard, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			panic("unexpected default transport")
		}
		cloned := standard.Clone()
		cloned.DialContext = (&net.Dialer{Timeout: dialTimeout}).DialContext
		transport = cloned
	}
	client := &http.Client{Transport: transport, Timeout: PublishTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	config.ResendAPIKey = bytes.Clone(config.ResendAPIKey)
	return &Publisher{config: config, logger: logger, client: client, failed: failed}
}

func (publisher *Publisher) Publish(ctx context.Context, message outbox.Message) error {
	if publisher.config.MailProvider == settings.Log {
		publisher.logger.InfoContext(ctx, "mail skipped", "message_id", message.ID, "kind", message.Kind)
		return nil
	}
	err := publisher.send(ctx, message)
	if err != nil {
		publisher.failed()
	}
	return err
}

type envelope struct {
	From    string   `json:"from"`
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
	HTML    string   `json:"html"`
}

func (publisher *Publisher) send(ctx context.Context, message outbox.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	delivery := context.WithoutCancel(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		delivery, cancel = context.WithDeadline(delivery, deadline)
		defer cancel()
	}
	config := publisher.config
	letter, subject, err := content(config, message)
	if err != nil {
		return err
	}
	text, card, err := letter.bodies()
	if err != nil {
		return errUnavailable
	}
	from := (&mail.Address{Name: config.AppName, Address: config.MailFrom}).String()
	payload, err := json.Marshal(envelope{From: from, To: []string{message.Recipient}, Subject: subject, Text: text, HTML: card})
	if err != nil {
		return errUnavailable
	}
	request, err := http.NewRequestWithContext(delivery, http.MethodPost, resendURL, bytes.NewReader(payload))
	if err != nil {
		return errUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+string(publisher.config.ResendAPIKey))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", fmt.Sprintf("%s%x-%d", keyPrefix, sha256.Sum256([]byte(publisher.config.AppBaseURL)), message.ID))
	response, err := publisher.client.Do(request)
	if err != nil {
		return errUnavailable
	}
	result := answer(response)
	if err := response.Body.Close(); err != nil && result == nil {
		return errUnavailable
	}
	return result
}

func answer(response *http.Response) error {
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil || len(data) > maxAnswerBytes {
		return errUnavailable
	}
	var result struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal(data, &result) != nil {
		return errUnavailable
	}
	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices && result.ID != "" {
		return nil
	}
	if response.StatusCode == http.StatusConflict && result.Name == keyConflict {
		return outbox.ErrMessageRejected
	}
	return errUnavailable
}
