package scanner

import (
	"context"
	"time"
)

func waitTick(ctx context.Context, ticks <-chan time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ticks:
	}
	return ctx.Err()
}
