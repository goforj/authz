package rbac

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
)

// TestScope verifies single edits, attribution, revocation and scope isolation.
func TestScope(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	north := s.Scope("north")
	e := north.As("pat")
	for _, err := range []error{
		e.CreateRole(ctx, "viewer", "read"), e.CreateRole(ctx, "editor"), e.Inherit(ctx, "editor", "viewer"),
		e.Grant(ctx, "editor", "edit"), e.Assign(ctx, "alice", "editor"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := north.Read(ctx)
	if err != nil || v.Actor() != "pat" || v.Revision() != 5 || !v.Allows("alice", "read") {
		t.Fatal(err)
	}
	g, err := s.Grants(ctx, "north", "alice")
	if err != nil || !g.CanAll("read", "edit") {
		t.Fatal(g, err)
	}
	if g, err = s.Grants(ctx, "south", "alice"); err != nil || g.Can("read") {
		t.Fatal(err)
	}
	for _, err := range []error{e.Revoke(ctx, "editor", "edit"), e.Detach(ctx, "editor", "viewer"), e.Remove(ctx, "alice", "editor"), e.DeleteRole(ctx, "editor")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range []error{e.Assign(ctx, " bad", "viewer"), north.As("").CreateRole(ctx, "viewer"), s.Scope("").As("pat").CreateRole(ctx, "a")} {
		if err != ErrInvalid {
			t.Fatal(err)
		}
	}
	for _, keys := range [][2]string{{"north", ""}, {"", "alice"}} {
		if _, err = s.Grants(ctx, keys[0], keys[1]); err != ErrInvalid {
			t.Fatal(err)
		}
	}
	if _, err = s.Apply(ctx, "north", "pat", 1<<63-1, Create("a")); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err = s.publish(ctx, "north", "pat", View{revision: 1<<63 - 1}, Create("a")); err != ErrInvalid {
		t.Fatal(err)
	}
}

// blockedCache holds the first publication open so other callers can join it.
type blockedCache struct {
	testCache
	started, release chan struct{}
	writes           atomic.Int32
}

// Set counts real cache publications while holding the first result.
func (c *blockedCache) Set(ctx context.Context, k string, data []byte, ttl time.Duration) error {
	if c.writes.Add(1) == 1 {
		close(c.started)
		<-c.release
	}
	return c.testCache.Set(ctx, k, data, ttl)
}

// waiting signals when a caller starts waiting on the active fill.
type waiting struct {
	context.Context
	once   sync.Once
	joined chan struct{}
}

// Done lets the test cancel a waiter independently of the caller loading grants.
func (w *waiting) Done() <-chan struct{} {
	w.once.Do(func() { close(w.joined) })
	return w.Context.Done()
}

// TestFill verifies one publication, cancellation and a warm second check.
func TestFill(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	if _, err := s.Apply(ctx, "n", "pat", 0, Create("a", "read"), Assign("alice", "a")); err != nil {
		t.Fatal(err)
	}
	cache := &blockedCache{testCache: testCache{data: map[string][]byte{}}, started: make(chan struct{}), release: make(chan struct{})}
	d, _ := authzcache.New(cache, "test", time.Minute)
	lookup := func(c context.Context) chan error {
		result := make(chan error, 1)
		go func() {
			g, err := s.CachedGrants(c, d, "n", "alice")
			if err == nil && !g.Can("read") {
				err = authz.ErrDenied
			}
			result <- err
		}()
		return result
	}
	first := lookup(ctx)
	<-cache.started
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	waiter := &waiting{Context: c, joined: make(chan struct{})}
	stopped := lookup(waiter)
	<-waiter.joined
	cancel()
	if err := <-stopped; err != context.Canceled {
		t.Fatal(err)
	}
	follower := &waiting{Context: ctx, joined: make(chan struct{})}
	other := lookup(follower)
	<-follower.joined
	close(cache.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Fatal(err)
	}
	g, err := s.fill(ctx, fillKey{d, "n", "alice", 1})
	if err != nil || !g.Can("read") || cache.writes.Load() != 1 {
		t.Fatal(g, err, cache.writes.Load())
	}
}

// cancelCache models a driver that completes an operation after the caller cancels.
type cancelCache struct {
	testCache
	cancel context.CancelFunc
	onRead bool
}

// Get returns a successful cache hit even if the context was canceled during I/O.
func (c cancelCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c.onRead {
		c.cancel()
	}
	return c.testCache.Get(ctx, key)
}

// Set simulates cancellation during publication of a freshly loaded grant.
func (c cancelCache) Set(ctx context.Context, key string, data []byte, ttl time.Duration) error {
	c.cancel()
	return c.testCache.Set(ctx, key, data, ttl)
}

// TestCanceledGrantRead requires the caller to stop on cancellation during both cold and warm reads.
func TestCanceledGrantRead(t *testing.T) {
	s := NewMemory()
	if _, err := s.Apply(context.Background(), "org", "pat", 0, Create("viewer", "read"), Assign("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	cache := testCache{data: map[string][]byte{}}
	for _, warm := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		d, err := authzcache.New(cancelCache{cache, cancel, warm}, "test", time.Minute)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		got, err := s.CachedGrants(ctx, d, "org", "alice")
		cancel()
		if err != context.Canceled || got.Can("read") {
			t.Errorf("warm=%t: %v %v", warm, got, err)
		}
	}
}

// TestDelayedPublication holds the old grant until the next revision has already denied access.
func TestDelayedPublication(t *testing.T) {
	ctx := t.Context()
	cache := &blockedCache{testCache: testCache{data: map[string][]byte{}}, started: make(chan struct{}), release: make(chan struct{})}
	roles, err := NewMemory().WithCache(cache, "late", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roles.Apply(ctx, "north", "owner", 0, Create("editor", "edit"), Assign("alice", "editor")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := roles.Grants(ctx, "north", "alice")
		done <- err
	}()
	select {
	case <-cache.started:
	case err := <-done:
		t.Fatal("fill did not start", err)
	}
	if err := roles.Scope("north").As("owner").Remove(ctx, "alice", "editor"); err != nil {
		close(cache.release)
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if g, err := roles.Grants(ctx, "north", "alice"); err != nil || g.Can("edit") {
			t.Error("stale decision", err)
		}
	}
	check()
	close(cache.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	check()
}
