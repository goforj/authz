package rbac

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/authz"
)

// awaitResult turns a stalled lookup into a failure at the waiting call site.
func awaitResult[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for concurrent operation")
		var zero T
		return zero
	}
}

// TestCanceledLoader proves that one abandoned request cannot cancel other clients
// that need the same role graph, assignment or grants.
func TestCanceledLoader(t *testing.T) {
	var calls flights[string, int]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	leader := make(chan error, 1)
	go func() {
		_, err := calls.load(ctx, "team", func() (int, error) {
			close(started)
			<-ctx.Done()
			return 0, ctx.Err()
		})
		leader <- err
	}()
	awaitResult(t, started)
	waitingCtx := &waiting{Context: t.Context(), joined: make(chan struct{})}
	result := make(chan int, 1)
	go func() {
		n, err := calls.load(waitingCtx, "team", func() (int, error) { return 5, nil })
		if err != nil {
			t.Errorf("live request inherited loader error: %v", err)
		}
		result <- n
	}()
	awaitResult(t, waitingCtx.joined)
	cancel()
	if err := awaitResult(t, leader); err != context.Canceled {
		t.Fatal(err)
	}
	if n := awaitResult(t, result); n != 5 {
		t.Fatalf("live request got %d, want a fresh load", n)
	}
}

type stalledStore struct {
	data    sync.Map
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

// Get keeps the fixture safe when different memberships are written concurrently.
func (c *stalledStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	data, ok := c.data.Load(key)
	if !ok {
		return nil, false, nil
	}
	return data.([]byte), true, nil
}

// Set holds the first admission in the driver until another client makes progress.
func (c *stalledStore) Set(ctx context.Context, key string, data []byte, _ time.Duration) error {
	if c.calls.Add(1) == 1 {
		close(c.started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.release:
		}
	}
	c.data.Store(key, data)
	return nil
}

// Delete records physical eviction independently of the local key index.
func (c *stalledStore) Delete(_ context.Context, key string) error {
	c.data.Delete(key)
	return nil
}

// TestIndependentAdmissions requires a stalled network write to leave unrelated
// users free to populate other cache slots, even in the same workspace.
func TestIndependentAdmissions(t *testing.T) {
	cache := &stalledStore{started: make(chan struct{}), release: make(chan struct{})}
	source, _ := observedStore(t)
	s, err := NewCached(t.Context(), source, CacheConfig{Store: cache, MaxUsers: 2})
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := s.Lookup(t.Context(), "north", "ann")
		first <- err
	}()
	awaitResult(t, cache.started)
	second := make(chan error, 1)
	go func() {
		_, err := s.Lookup(t.Context(), "north", "bob")
		second <- err
	}()
	if err := awaitResult(t, second); err != nil {
		t.Error(err)
	}
	close(cache.release)
	if err := awaitResult(t, first); err != nil {
		t.Error(err)
	}
}

// TestAdmissionWait checks both kinds of contention at capacity. Rewriting a
// busy key and admitting a new key must wait for the same physical slot.
func TestAdmissionWait(t *testing.T) {
	ctx := t.Context()
	cache := &stalledStore{started: make(chan struct{}), release: make(chan struct{})}
	m := &memberships{Store: cache, limit: 1}
	first := make(chan error, 1)
	go func() { first <- m.Set(ctx, "a", []byte("old"), time.Minute) }()
	awaitResult(t, cache.started)
	for _, key := range []string{"a", "b"} {
		canceled, cancel := context.WithCancel(ctx)
		waitCtx := &waiting{Context: canceled, joined: make(chan struct{})}
		result := make(chan error, 1)
		go func() { result <- m.Set(waitCtx, key, []byte("canceled"), time.Minute) }()
		awaitResult(t, waitCtx.joined)
		cancel()
		if err := awaitResult(t, result); err != context.Canceled {
			t.Fatal(err)
		}
	}
	newCtx := &waiting{Context: ctx, joined: make(chan struct{})}
	last := make(chan error, 1)
	go func() { last <- m.Set(newCtx, "b", []byte("new"), time.Minute) }()
	awaitResult(t, newCtx.joined)
	close(cache.release)
	if err := awaitResult(t, first); err != nil {
		t.Fatal(err)
	}
	if err := awaitResult(t, last); err != nil {
		t.Fatal(err)
	}
	if _, present := cache.data.Load("a"); present {
		t.Fatal("delayed set survived eviction")
	}
	if data, found, err := m.Get(ctx, "b"); err != nil || !found || string(data) != "new" {
		t.Fatal(data, found, err)
	}
}

// TestConcurrentCapacity forces wraparound in a small ring with repeated
// readers and writers, then reconciles all retained values with the driver.
func TestConcurrentCapacity(t *testing.T) {
	cache := &stalledStore{started: make(chan struct{}), release: make(chan struct{})}
	close(cache.release)
	m := &memberships{Store: cache, limit: 7}
	var workers sync.WaitGroup
	for worker := range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range 100 {
				key := string(rune('a' + (i+worker)%13))
				if err := m.Set(t.Context(), key, []byte(key), time.Minute); err != nil {
					t.Error(err)
					return
				}
				if data, ok, err := m.Get(t.Context(), key); err != nil || ok && string(data) != key {
					t.Errorf("crossed cache entries for %s: %s %v", key, data, err)
					return
				}
			}
		}()
	}
	workers.Wait()
	var size int
	cache.data.Range(func(key, data any) bool {
		size++
		k := key.(string)
		if body, ok, err := m.Get(t.Context(), k); err != nil || !ok || string(body) != k {
			t.Errorf("untracked cache entry %s", k)
		}
		return true
	})
	if size != m.limit || len(m.pending) != 0 {
		t.Fatal(size, len(m.pending))
	}
	for _, k := range m.order {
		if _, ok := cache.data.Load(k); !ok {
			t.Fatalf("missing %q", k)
		}
	}
}

type pausedCache struct {
	*stalledStore
	get             atomic.Bool
	started, resume chan struct{}
}

// Get holds an actual cached value across publication of a newer revision.
func (c *pausedCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	data, found, err := c.stalledStore.Get(ctx, key)
	if c.get.CompareAndSwap(true, false) {
		close(c.started)
		select {
		case <-c.resume:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	return data, found, err
}

// TestCacheIORevocation pauses the cache at each point where an assignment
// can cross a commit. Neither an unrelated request nor the editor may hold
// the scope lock while waiting for the driver.
func TestCacheIORevocation(t *testing.T) {
	for _, phase := range []string{"read", "fill", "publish"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			started, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			cache := &pausedCache{stalledStore: &stalledStore{started: started, release: resume}, started: started, resume: resume}
			source, _ := observedStore(t)
			s, err := NewCached(ctx, source, CacheConfig{Store: cache, SingleWriter: true})
			if err != nil {
				t.Fatal(err)
			}
			if phase != "fill" {
				cache.calls.Store(1)
				requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
				cache.get.Store(true)
			}
			lookup := func() <-chan error {
				done := make(chan error, 1)
				go func() {
					member, err := s.Lookup(ctx, "north", "ann")
					if err == nil && (member.Grants.Can("read") || len(member.Roles) != 0) {
						err = errors.New("revoked membership returned")
					}
					done <- err
				}()
				return done
			}
			remove := func() <-chan error {
				done := make(chan error, 1)
				go func() { done <- s.Scope("north").As("editor").Remove(ctx, "ann", "reader") }()
				return done
			}
			check := func(done <-chan error) {
				t.Helper()
				if err := awaitResult(t, done); err != nil {
					t.Fatal(err)
				}
			}
			var paused <-chan error
			if phase == "publish" {
				paused = remove()
			} else {
				paused = lookup()
			}
			awaitResult(t, started)
			if phase != "publish" {
				check(remove())
			}
			check(lookup())
			release()
			check(paused)
			requireMember(t, s, "ann", 2, nil)
		})
	}
}
