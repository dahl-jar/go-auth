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

func (publisher *Publisher) Publish(ctx context.Context, message outbox.Message) error {
	publisher.Calls = append(publisher.Calls, message)
	if publisher.OnPublish != nil {
		return publisher.OnPublish(ctx)
	}
	return nil
}
