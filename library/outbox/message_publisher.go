package outbox

import (
	"context"
	"errors"
)

var ErrMessageRejected = errors.New("outbox: message rejected")

type Publisher interface {
	Publish(ctx context.Context, message Message) error
}
