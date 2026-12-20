package rbac

import (
	"context"
	"sync"
)

// parallelChecks lets a second reader proceed past one slow primary query.
// Once both are busy, requests for this scope share the next query.
const parallelChecks = 2

// revisions groups callers only before a primary query starts. A check already
// in progress could have selected an older revision before a caller arrived.
type revisions struct {
	mu    sync.Mutex
	slots chan struct{}
	next  *flight[uint64]
}

// head checks the primary without a timer, stale window or background worker.
// A quiet scope runs the query immediately without allocating a flight.
func (q *revisions) head(ctx context.Context, b backend, scope string) (uint64, error) {
	for {
		q.mu.Lock()
		if q.slots == nil {
			q.slots = make(chan struct{}, parallelChecks)
		}
		if queued := q.next; queued != nil {
			q.mu.Unlock()
			if n, err, retry := queued.wait(ctx); !retry {
				return n, err
			}
			continue
		}
		select {
		case q.slots <- struct{}{}:
			q.mu.Unlock()
			defer q.release()
			return b.head(ctx, scope)
		default:
			queued := newFlight[uint64]()
			q.next = queued
			q.mu.Unlock()
			defer close(queued.done)
			return queued.run(ctx, func() (uint64, error) { return q.dispatch(ctx, b, scope) })
		}
	}
}

// dispatch closes registration before sending the query. A canceled owner
// unregisters before waking its waiters so they can retry on their own terms.
func (q *revisions) dispatch(ctx context.Context, b backend, scope string) (uint64, error) {
	select {
	case q.slots <- struct{}{}:
		defer q.release()
	case <-ctx.Done():
	}
	q.mu.Lock()
	q.next = nil
	q.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return b.head(ctx, scope)
}

// release frees a slot even if the primary driver panics.
func (q *revisions) release() { <-q.slots }
