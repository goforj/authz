package rbac

import (
	"context"
	"errors"
	"sync"
)

// errInterrupted keeps waiters from mistaking an interrupted call for a valid result.
var errInterrupted = errors.New("rbac: shared lookup interrupted")

// flights shares only concurrent loads. Long-lived entries belong to the bounded caches.
type flights[K comparable, V any] struct {
	active sync.Map
}

type flight[V any] struct {
	done  chan struct{}
	value V
	err   error
	retry bool
}

// newFlight fails closed if the owner panics before publishing a result.
func newFlight[V any]() *flight[V] {
	return &flight[V]{done: make(chan struct{}), err: errInterrupted}
}

// wait lets a live caller retry work abandoned by the owner. A database or
// cache failure on an active request must still reach all the waiters.
func (f *flight[V]) wait(ctx context.Context) (V, error, bool) {
	select {
	case <-ctx.Done():
	case <-f.done:
	}
	if err := ctx.Err(); err != nil {
		var zero V
		return zero, err, false
	}
	return f.value, f.err, f.retry
}

// run distinguishes cancellation by the owner from an independent driver timeout.
func (f *flight[V]) run(ctx context.Context, lookup func() (V, error)) (V, error) {
	f.value, f.err = lookup()
	f.retry = f.err != nil && ctx.Err() != nil && errors.Is(f.err, ctx.Err())
	return f.value, f.err
}

// load unregisters a finished call before waking waiters so a retry always
// joins new work. The caller that created the flight owns its context.
func (f *flights[K, V]) load(ctx context.Context, key K, lookup func() (V, error)) (V, error) {
	pending := newFlight[V]()
	for {
		active, loaded := f.active.LoadOrStore(key, pending)
		if !loaded {
			defer close(pending.done)
			defer f.active.Delete(key)
			return pending.run(ctx, lookup)
		}
		if value, err, retry := active.(*flight[V]).wait(ctx); !retry {
			return value, err
		}
	}
}
