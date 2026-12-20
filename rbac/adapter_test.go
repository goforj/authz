package rbac

import (
	"context"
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
	var slot graphSlot
	for range 2 {
		if _, err := slot.refresh(ctx, s, "a", 1); err != nil {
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
