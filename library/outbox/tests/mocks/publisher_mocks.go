package mocks

import (
	"context"

	"github.com/dahl-jar/go-auth/library/outbox"
)

type Publisher struct {
	Calls     []outbox.Message
	OnPublish func(context.Context) error
}

var _ outbox.Publisher = (*Publisher)(nil)

func (p *Publisher) Publish(ctx context.Context, message outbox.Message) error {
	p.Calls = append(p.Calls, message)
	if p.OnPublish != nil {
		return p.OnPublish(ctx)
	}
	return nil
}
