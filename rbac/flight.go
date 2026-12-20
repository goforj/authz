package rbac

import (
	"context"
	"sync"
)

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
	pending := &flight[V]{done: make(chan struct{})}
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
	defer f.active.Delete(key)
	defer close(pending.done)
	pending.value, pending.err = lookup()
	return pending.value, pending.err
}
