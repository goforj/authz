package rbac

import (
	"context"
	"errors"
	"testing"
)

type pausedHeads struct {
	backend
	reads chan chan struct{}
}

// head pauses after the primary has selected a revision. A later caller
// must not see this value when a peer commits while the query is paused.
func (b *pausedHeads) head(ctx context.Context, scope string) (uint64, error) {
	n, err := b.backend.head(ctx, scope)
	release := make(chan struct{})
	select {
	case b.reads <- release:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case <-release:
		return n, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// TestRevisionWaves keeps two checks in the database, then queues readers
// before and after revocation. Each group requires its own fresh revision.
func TestRevisionWaves(t *testing.T) {
	ctx := t.Context()
	source := NewMemory()
	if _, err := source.Apply(ctx, "north", "seed", 0, Create("staff", "read"), Assign("ann", "staff")); err != nil {
		t.Fatal(err)
	}
	probe := &pausedHeads{backend: source.backend, reads: make(chan chan struct{}, 64)}
	checked, err := NewCached(ctx, newStore(probe), CacheConfig{Load: OnStartup, Scopes: []string{"north"}})
	if err != nil {
		t.Fatal(err)
	}
	start := func(ctx context.Context, revision uint64, read bool) <-chan error {
		result := make(chan error, 1)
		go func() {
			m, err := checked.Lookup(ctx, "north", "ann")
			if err == nil && (m.Revision < revision || m.Grants.Can("read") != read) {
				err = errors.New("unexpected membership or revision")
			}
			result <- err
		}()
		return result
	}
	queue := func(revision uint64, read bool) []<-chan error {
		t.Helper()
		var results []<-chan error
		for range 32 {
			wait := &waiting{Context: ctx, joined: make(chan struct{})}
			results = append(results, start(wait, revision, read))
			awaitResult(t, wait.joined)
		}
		return results
	}
	check := func(results []<-chan error) {
		t.Helper()
		for _, result := range results {
			if err := awaitResult(t, result); err != nil {
				t.Fatal(err)
			}
		}
	}
	var active []<-chan error
	var holds []chan struct{}
	for range parallelChecks {
		active = append(active, start(ctx, 1, true))
		holds = append(holds, awaitResult(t, probe.reads))
	}
	before := queue(1, true)
	close(holds[0])
	first := awaitResult(t, probe.reads)
	if err := source.Scope("north").As("peer").Remove(ctx, "ann", "staff"); err != nil {
		t.Fatal(err)
	}
	after := queue(2, false)
	close(first)
	second := awaitResult(t, probe.reads)
	for _, h := range holds[1:] {
		close(h)
	}
	check(active)
	check(before)
	close(second)
	check(after)
	if len(probe.reads) != 0 {
		t.Fatal("duplicated a queued revision check")
	}
}

// TestRevisionQueueCancellation exercises an owner leaving the queue and a
// different caller abandoning its wait. Neither may strand the next query.
func TestRevisionQueueCancellation(t *testing.T) {
	ctx := t.Context()
	probe := &pausedHeads{backend: NewMemory().backend, reads: make(chan chan struct{}, 64)}
	var q revisions
	run := func(ctx context.Context) <-chan error {
		result := make(chan error, 1)
		go func() {
			_, err := q.head(ctx, probe, "north")
			result <- err
		}()
		return result
	}
	var reads []<-chan error
	var holds []chan struct{}
	for range parallelChecks {
		reads = append(reads, run(ctx))
		holds = append(holds, awaitResult(t, probe.reads))
	}
	queued := func(ctx context.Context) <-chan error {
		t.Helper()
		wait := &waiting{Context: ctx, joined: make(chan struct{})}
		result := run(wait)
		awaitResult(t, wait.joined)
		return result
	}
	owner, stop := context.WithCancel(ctx)
	defer stop()
	leader := queued(owner)
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	waiter := queued(wctx)
	live := queued(ctx)
	cancel()
	if err := awaitResult(t, waiter); err != context.Canceled {
		t.Fatal(err)
	}
	stop()
	if err := awaitResult(t, leader); err != context.Canceled {
		t.Fatal(err)
	}
	for _, hold := range holds {
		close(hold)
	}
	close(awaitResult(t, probe.reads))
	for _, result := range append(reads, live) {
		if err := awaitResult(t, result); err != nil {
			t.Error(err)
		}
	}
}
