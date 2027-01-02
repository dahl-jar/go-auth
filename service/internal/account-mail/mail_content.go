package accountmail

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/url"
	"strings"

	"github.com/dahl-jar/go-auth/library/outbox"

	"github.com/dahl-jar/go-auth/service/internal/settings"
)

//go:embed mail_card.html
var mailCardSource string

var mailCard = template.Must(template.New("mail").Parse(mailCardSource))

type letter struct {
	Heading, First, Second, Button, Link, Footer, Name, Host string
}

func content(config settings.Config, message outbox.Message) (letter, string, error) {
	origin, err := url.Parse(config.AppBaseURL)
	if err != nil {
		return letter{}, "", err
	}
	name := config.AppName
	mail := letter{Name: name, Host: origin.Host}
	var subject string
	const reset = "Reset password"
	const forgot = "/forgot-password"
	switch message.Kind {
	case outbox.KindEmailVerification:
		if message.Token == "" {
			return letter{}, "", outbox.ErrMessageRejected
		}
		subject = "Confirm your " + name + " email"
		mail.Heading = "Confirm your email"
		mail.First = "Welcome to " + name + "."
		mail.Second = "Confirm this email address within 24 hours."
		mail.Button = "Confirm email"
		mail.Link = config.AppBaseURL + "/verify-email?token=" + url.QueryEscape(message.Token)
		mail.Footer = "If you did not sign up, ignore this email. No account will be created."
	case outbox.KindSignupAttempt:
		subject = "Someone tried to sign up with your email"
		mail.Heading = subject
		mail.First = "Someone used this email address to sign up for " + name + ", and you already have an account."
		mail.Second = "If this was you, log in or reset your password. If it wasn't, you can ignore this email."
		mail.Button = reset
		mail.Link = config.AppBaseURL + forgot
		mail.Footer = "Your account and password stay unchanged."
	case outbox.KindPasswordReset:
		if message.Token == "" {
			return letter{}, "", outbox.ErrMessageRejected
		}
		subject = "Reset your " + name + " password"
		mail.Heading = "Reset your password"
		mail.First = "Someone asked to reset the password on this account."
		mail.Second = "If that was you, reset it within 15 minutes."
		mail.Button = reset
		mail.Link = config.AppBaseURL + "/reset-password?token=" + url.QueryEscape(message.Token)
		mail.Footer = "If it was not you, ignore this email. Your password stays unchanged."
	case outbox.KindPasswordChanged:
		subject = "Your " + name + " password was changed"
		mail.Heading = "Your password was changed"
		mail.First = "The password on your " + name + " account was changed."
		mail.Second = "If it was not you, reset your password now."
		mail.Button = reset
		mail.Link = config.AppBaseURL + forgot
		mail.Footer = "If you changed it, you can ignore this email."
	case outbox.KindAccountDeleted:
		subject = "Your " + name + " account was deleted"
		mail.Heading = "Your account was deleted"
		mail.First = "You can no longer log in to " + name + "."
		mail.Second = "Your account cannot be restored."
		grace := config.DeletionGracePeriod.String()
		if config.DeletionGracePeriod == settings.DefaultDeletionGracePeriod {
			grace = "30 days"
		}
		mail.Footer = "We will remove your data after " + grace + "."
	default:
		return letter{}, "", outbox.ErrMessageRejected
	}
	return mail, subject, nil
}

func (mail letter) bodies() (string, string, error) {
	paragraphs := []string{mail.First, mail.Second}
	if mail.Link != "" {
		paragraphs = append(paragraphs, mail.Button+": "+mail.Link)
	}
	var card bytes.Buffer
	if err := mailCard.Execute(&card, mail); err != nil {
		return "", "", err
	}
	return strings.Join(append(paragraphs, mail.Footer), "\n\n"), card.String(), nil
}
