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
}

// load lets waiters leave independently while the first caller owns the database operation.
func (f *flights[K, V]) load(ctx context.Context, key K, lookup func() (V, error)) (V, error) {
	pending := &flight[V]{done: make(chan struct{}), err: errInterrupted}
	active, loaded := f.active.LoadOrStore(key, pending)
	if loaded {
		other := active.(*flight[V])
		select {
		case <-ctx.Done():
			var zero V
			return zero, ctx.Err()
		case <-other.done:
			return other.value, other.err
		}
	}
	defer close(pending.done)
	defer f.active.Delete(key)
	pending.value, pending.err = lookup()
	return pending.value, pending.err
}
