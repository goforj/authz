package rbac

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac/internal/driver"
)

type testDriver struct {
	record   driver.Record
	rev      uint64
	borrowed bool
}

// Cacheable prevents publication before the parent transaction commits.
func (d *testDriver) Cacheable() bool { return !d.borrowed }

// Head supplies the committed revision for the cache directory.
func (d *testDriver) Head(context.Context, string) (uint64, error) { return d.rev, nil }

// Migrate models a driver with a pre-provisioned schema.
func (d *testDriver) Migrate(context.Context) error { return nil }

// Load lets the test supply invalid audit metadata.
func (d *testDriver) Load(context.Context, string, uint64, driver.Membership) (uint64, driver.Record, error) {
	return d.rev, d.record, nil
}

// Append retains the revision for a subsequent cache fill.
func (d *testDriver) Append(_ context.Context, _ string, n uint64, _, after driver.Record) error {
	d.rev = n
	d.record = after
	return nil
}

// TestDriver checks audit validation and both cache entry points for borrowed transactions.
func TestDriver(t *testing.T) {
	ctx := context.Background()
	d := new(testDriver)
	s := NewStore(d)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "north", "admin", 0, Create("reader", "read"), Assign("alice", "reader")); err != nil {
		t.Fatal(err)
	}
	cache := testCache{data: map[string][]byte{}}
	cached, err := s.WithCache(cache, "app", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if g, err := cached.Grants(ctx, "north", "alice"); err != nil || !g.Can("read") {
		t.Fatal(err)
	}
	d.record.Actor = ""
	if _, err := s.Read(ctx, "north"); err != ErrInvalid {
		t.Fatal(err)
	}
	d.borrowed = true
	if _, err := s.WithCache(cache, "app", time.Minute); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.CachedGrants(ctx, cached.directory, "north", "alice"); err != ErrInvalid {
		t.Fatal(err)
	}
}

// Assignments models a membership read independent of the role graph.
func (d *testDriver) Assignments(ctx context.Context, _ string, _ uint64, subject string) ([]authz.Role, error) {
	return d.record.Members[subject], ctx.Err()
}

// TestGraphs verifies that the cache cannot mask a new revision or unknown membership.
func TestGraphs(t *testing.T) {
	ctx := context.Background()
	d := new(testDriver)
	s := NewStore(d)
	if _, err := s.Grants(ctx, "a", "u"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "a", "admin", 0, Create("user", "read"), Assign("u", "user")); err != nil {
		t.Fatal(err)
	}
	if g, err := s.Grants(ctx, "a", "u"); err != nil || !g.Can("read") {
		t.Fatal(err)
	}
	var slot atomic.Pointer[graph]
	for range 2 {
		if _, err := refresh(ctx, s, &slot, graphKey{"a", 1}); err != nil {
			t.Fatal(err)
		}
	}
	d.record.Members["u"] = []authz.Role{"bad"}
	if _, err := s.Grants(ctx, "a", "u"); err == nil {
		t.Fatal("expected unknown role")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Grants(canceled, "a", "u"); err != context.Canceled {
		t.Fatal(err)
	}
	d.rev++
	d.record.Actor = ""
	if _, err := s.Grants(ctx, "a", "u"); err != ErrInvalid {
		t.Fatal(err)
	}
}

type slowDriver struct {
	testDriver
	started chan struct{}
	release chan struct{}
}

// Load stalls a single catalog read so a second caller can cancel while waiting.
func (d *slowDriver) Load(ctx context.Context, scope string, n uint64, members driver.Membership) (uint64, driver.Record, error) {
	if n != 0 && scope == "north" {
		close(d.started)
		<-d.release
	}
	return d.testDriver.Load(ctx, scope, n, members)
}

// TestGraphWaiterCancellation ensures a slow database cannot hold a canceled waiter.
func TestGraphWaiterCancellation(t *testing.T) {
	d := &slowDriver{started: make(chan struct{}), release: make(chan struct{})}
	s := NewStore(d)
	if _, err := s.Apply(t.Context(), "north", "owner", 0, Create("user", "read"), Assign("u", "user")); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := s.Grants(t.Context(), "north", "u")
		first <- err
	}()
	<-d.started
	ctx, cancel := context.WithCancel(t.Context())
	waiter := &waiting{Context: ctx, joined: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := s.Grants(waiter, "north", "u")
		done <- err
	}()
	select {
	case <-waiter.joined:
	case <-time.After(time.Second):
		t.Error("second caller did not join the pending catalog read")
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("canceled caller still blocked on catalog read")
	}
	close(d.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

// TestCanceledDriverRead rejects data from a driver that completes after the caller stops waiting.
func TestCanceledDriverRead(t *testing.T) {
	d := new(testDriver)
	store := NewStore(d)
	if _, err := store.Apply(t.Context(), "north", "owner", 0, Create("reader", "read"), Assign("a", "reader")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if view, err := store.Read(ctx, "north"); err != context.Canceled || view.Allows("a", "read") {
		t.Fatalf("read after cancellation returned access: %v", err)
	}
}

// TestInterruptedFlight ensures a failed leader cannot publish a successful zero value to other callers.
func TestInterruptedFlight(t *testing.T) {
	var loads flights[string, *graph]
	started, release := make(chan struct{}), make(chan struct{})
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		_, _ = loads.load(t.Context(), "scope", func() (*graph, error) {
			close(started)
			<-release
			panic("driver stopped")
		})
	}()
	<-started
	waiter := &waiting{Context: t.Context(), joined: make(chan struct{})}
	result := make(chan error, 1)
	go func() {
		_, err := loads.load(waiter, "scope", func() (*graph, error) {
			t.Error("duplicated a running load")
			return nil, nil
		})
		result <- err
	}()
	<-waiter.joined
	close(release)
	if recovered := <-panicked; recovered != "driver stopped" {
		t.Fatal("lost the original panic", recovered)
	}
	if err := <-result; err == nil {
		t.Fatal("waiter received a nil graph without an error")
	}
	next := new(graph)
	if got, err := loads.load(t.Context(), "scope", func() (*graph, error) { return next, nil }); err != nil || got != next {
		t.Fatal("interrupted flight blocked a retry", err)
	}
}
