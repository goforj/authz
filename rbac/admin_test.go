package rbac

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
)

// TestHistory checks inherited decisions, defensive copies and role deletion.
func TestHistory(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	keys := []authz.Permission{"read", "read"}
	roles := []authz.Role{"editor"}
	changes := []Change{Create("viewer"), Grant("viewer", keys...), Create("editor", "write"), Inherit("editor", "viewer"), Assign("alice", roles...)}
	keys[0] = "admin"
	roles[0] = "viewer"
	v, err := s.Apply(ctx, "one", "pat", 0, changes...)
	if err != nil {
		t.Fatal(err)
	}
	if v.Revision() != 1 || v.Actor() != "pat" || v.ChangedAt().UnixMilli() <= 0 || !v.Allows("alice", "write") || !v.Grants("alice").Can("read") {
		t.Fatal("grants", v)
	}
	d := v.Explain("alice", "read")
	if d.Revision != 1 || !slices.Equal(d.Path, []authz.Role{"editor", "viewer"}) {
		t.Fatal(d)
	}
	direct, parents, ok := v.Direct("editor")
	if !ok || len(direct) != 1 || len(parents) != 1 {
		t.Fatal("definition")
	}
	direct[0] = "bad"
	parents[0] = "bad"
	v.Roles("alice")[0] = "bad"
	delete(v.Catalog().Roles, "viewer")
	direct, parents, _ = v.Direct("editor")
	if direct[0] != "write" || parents[0] != "viewer" || !v.Allows("alice", "read") {
		t.Fatal("aliases")
	}
	v2, err := s.Apply(ctx, "one", "kim", 1, Revoke("editor", "write"), Grant("viewer", "export"))
	if err != nil || v2.Allows("alice", "write") || !v2.Allows("alice", "export") {
		t.Fatal(err)
	}
	v3, err := s.Apply(ctx, "one", "kim", 2, Detach("editor", "viewer"), Delete("viewer"), Remove("alice", "editor"), Delete("editor"))
	if err != nil || v3.Allows("alice", "read") || len(v3.Roles("alice")) != 0 {
		t.Fatal(err)
	}
	old, err := s.At(ctx, "one", 1)
	if err != nil || !old.Allows("alice", "read") {
		t.Fatal("history", err)
	}
	current, err := s.Read(ctx, "one")
	if err != nil || current.Revision() != 3 {
		t.Fatal("head", err)
	}
	if _, err := s.Apply(ctx, "two", "pat", 0, changes...); err != nil {
		t.Fatal(err)
	}
}

// TestInvalidBatch verifies that an error discards every preceding edit.
func TestInvalidBatch(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	if _, err := s.Apply(ctx, "a", "pat", 0, Create("base", "read"), Create("child"), Inherit("child", "base"), Assign("u", "child")); err != nil {
		t.Fatal(err)
	}
	for _, change := range []Change{{}, Create(""), Create("base"), Create("bad", ""), Revoke("missing", "a"), Grant("base"), Grant("base", ""), Delete("missing"), Delete("child"), Delete("base"), Inherit("missing", "base"), Inherit("base", "child"), Assign("", "base"), Assign("u", "unknown"), Remove("u")} {
		if _, err := s.Apply(ctx, "a", "pat", 1, Grant("base", "bad"), change); err == nil {
			t.Fatal("invalid edit accepted")
		}
		v, err := s.Read(ctx, "a")
		if err != nil || v.Revision() != 1 || v.Allows("u", "bad") {
			t.Fatal("partial edit", err)
		}
	}
	if _, err := s.Apply(ctx, "a", "pat", 0, Create("x")); err != authz.ErrConflict {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "a", "", 1, Create("x")); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "a", "pat", 1); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "", "pat", 0, Create("x")); err != ErrInvalid {
		t.Fatal(err)
	}
	for _, n := range []uint64{0, 2, 1 << 63} {
		if _, err := s.At(ctx, "a", n); err != ErrNotFound {
			t.Fatal(err)
		}
	}
	changes := make([]Change, 16384)
	for i := range changes {
		changes[i] = Assign(fmt.Sprintf("%0256d", i), "base")
	}
	if _, err := s.Apply(ctx, "a", "pat", 1, changes...); err != ErrInvalid {
		t.Fatal("size", err)
	}
}

// TestCorrupt refuses malformed records and orphan assignments before use.
func TestCorrupt(t *testing.T) {
	s := NewMemory()
	m := s.backend.(*memory)
	for _, raw := range []string{"{", "null", `{"Version":2,"Actor":"a","Time":1,"Roles":{},"Members":{}}`, `{"Version":1,"Actor":"a","Time":1,"Roles":{},"Members":{},"extra":0}`, `{"Version":1,"Actor":"a","Time":1,"Roles":{},"Members":{"":[]}}`, `{"Version":1,"Actor":"a","Time":1,"Roles":{},"Members":{"x":["r"]}}`} {
		m.log["a"] = [][]byte{[]byte(raw)}
		if _, err := s.Read(context.Background(), "a"); err == nil {
			t.Fatal(raw)
		}
	}
}

type testCache struct {
	data    map[string][]byte
	failure error
}

// Get distinguishes cold lookups from successfully cached empty assignments.
func (c testCache) Get(_ context.Context, k string) ([]byte, bool, error) {
	v, ok := c.data[k]
	return v, ok, nil
}

// Set permits simulated cache publication failure.
func (c testCache) Set(_ context.Context, k string, data []byte, _ time.Duration) error {
	if c.failure != nil {
		return c.failure
	}
	c.data[k] = data
	return nil
}

// Delete implements the directory's eviction operation.
func (c testCache) Delete(context.Context, string) error { return nil }

// TestCachedGrants checks misses, failures and successful revocation with the old entry retained.
func TestCachedGrants(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	cache := testCache{data: map[string][]byte{}}
	d, _ := authzcache.New(cache, "service", time.Minute)
	if _, err := s.CachedGrants(ctx, d, "", "a"); err != ErrInvalid {
		t.Fatal(err)
	}
	if g, err := s.CachedGrants(ctx, d, "north", "alice"); err != nil || g.Can("read") {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "north", "pat", 0, Create("viewer", "read"), Assign("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	cache.failure = errors.New("offline")
	broken, _ := authzcache.New(cache, "service", time.Minute)
	if g, err := s.CachedGrants(ctx, broken, "north", "alice"); err != cache.failure || g.Can("read") {
		t.Fatal(err)
	}
	for range 2 {
		if g, err := s.CachedGrants(ctx, d, "north", "alice"); err != nil || !g.Can("read") {
			t.Fatal(err)
		}
	}
	if _, err := s.Apply(ctx, "north", "pat", 1, Remove("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	if g, err := s.CachedGrants(ctx, d, "north", "alice"); err != nil || g.Can("read") {
		t.Fatal(err)
	}
	m := s.backend.(*memory)
	m.log["north"][1] = nil
	if _, err := s.CachedGrants(ctx, d, "north", "other"); err == nil {
		t.Fatal("corrupt record")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Apply(canceled, "north", "pat", 1, Create("x")); err != context.Canceled {
		t.Fatal(err)
	}
	if err := m.append(canceled, "a", 1, record{}, record{}); err != context.Canceled {
		t.Fatal(err)
	}
	if err := m.append(ctx, "north", 1, record{}, record{}); err != authz.ErrConflict {
		t.Fatal(err)
	}
}

// failingLookup simulates an adapter joining a backend failure with a miss.
type failingLookup struct {
	testCache
	calls, failAt int
}

// Get injects a failure on either the first lookup or the fill's recheck.
func (c *failingLookup) Get(ctx context.Context, key string) ([]byte, bool, error) {
	c.calls++
	if c.calls == c.failAt {
		return nil, false, errors.Join(authzcache.ErrMiss, outage)
	}
	return c.testCache.Get(ctx, key)
}

// TestCacheFailure verifies a simultaneous miss and failure cannot publish a grant.
func TestCacheFailure(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	if _, err := store.Apply(ctx, "org", "pat", 0, Create("r", "read"), Assign("alice", "r")); err != nil {
		t.Fatal(err)
	}
	for _, failAt := range []int{1, 2} {
		c := &failingLookup{testCache: testCache{data: map[string][]byte{}}, failAt: failAt}
		d, err := authzcache.New(c, "test", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		g, err := store.CachedGrants(ctx, d, "org", "alice")
		if !errors.Is(err, outage) || g.Can("read") || len(c.data) > 0 {
			t.Errorf("lookup %d returned %v, %v", failAt, g, err)
		}
	}
}

// TestMemoryRestart keeps a previous process's grants out of a new in-memory history.
func TestMemoryRestart(t *testing.T) {
	ctx := context.Background()
	cache := testCache{data: map[string][]byte{}}
	directory, err := authzcache.New(cache, "deployment", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	scope := fmt.Sprintf("%0256d", 1)
	before, after := NewMemory(), NewMemory()
	if _, err = before.Apply(ctx, scope, "setup", 0, Create("member", "publish"), Assign("alice", "member")); err != nil {
		t.Fatal(err)
	}
	if _, err = after.Apply(ctx, scope, "setup", 0, Create("member", "read"), Assign("alice", "member")); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*Store{before, after, before, after} {
		g, err := store.CachedGrants(ctx, directory, scope, "alice")
		if err != nil || g.Can("publish") != (store == before) || g.Can("read") != (store == after) {
			t.Fatalf("wrong history at revision 1: %v, %v", g.Permissions(), err)
		}
	}
	if len(cache.data) != 2 {
		t.Fatal("expected two isolated entries", len(cache.data))
	}
}

// TestCatalogOrder keeps exports comparable when the same revision is loaded again.
func TestCatalogOrder(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	initial, err := store.Apply(ctx, "north", "setup", 0, Create("writer", "write", "read"), Create("admin", "delete", "write"))
	if err != nil {
		t.Fatal(err)
	}
	want := initial.Permissions()
	for range 10 {
		view, err := store.At(ctx, "north", initial.Revision())
		if err != nil {
			t.Fatal(err)
		}
		if got := view.Catalog().Permissions; !slices.Equal(got, want) {
			t.Fatalf("export %v, inventory %v", got, want)
		}
	}
}

// TestWithCache checks that cache configuration is local to a handle while edits
// and revocations are visible across all handles to the same history.
func TestWithCache(t *testing.T) {
	ctx := context.Background()
	base := NewMemory()
	cache := testCache{data: map[string][]byte{}}
	if s, err := base.WithCache(cache, "", time.Minute); err == nil || s != nil {
		t.Fatal("empty namespace accepted")
	}
	if s, err := base.WithCache(cache, "test", 0); err == nil || s != nil {
		t.Fatal("zero expiry accepted")
	}
	cached, err := base.WithCache(cache, "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	offline := errors.New("offline")
	broken, err := cached.WithCache(testCache{failure: offline}, "other", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cached.Apply(ctx, "club", "pat", 0, Create("viewer", "read"), Assign("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	if g, err := base.Grants(ctx, "club", "alice"); err != nil || !g.Can("read") || len(cache.data) != 0 {
		t.Fatal("base cache changed", err)
	}
	if g, err := cached.Grants(ctx, "club", "alice"); err != nil || !g.Can("read") || len(cache.data) != 1 {
		t.Fatal("cache fill", err)
	}
	if g, err := broken.Grants(ctx, "club", "alice"); err != offline || g.Can("read") {
		t.Fatal("cache failure", err)
	}
	if _, err := base.Apply(ctx, "club", "pat", 1, Remove("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	if g, err := cached.Grants(ctx, "club", "alice"); err != nil || g.Can("read") {
		t.Fatal("stale grant", err)
	}
}

// TestGrantSlotCollision simulates an old fill displacing the current revision.
func TestGrantSlotCollision(t *testing.T) {
	ctx := t.Context()
	data := map[string][]byte{}
	slots := grantSlots{Store: testCache{data: data}}
	data[slots.slot("new")] = []byte("old\x00[\"read\"]")
	if _, ok, err := slots.Get(ctx, "new"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := slots.Set(ctx, "new", []byte("[]"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if b, ok, err := slots.Get(ctx, "new"); !ok || err != nil || string(b) != "[]" {
		t.Fatal(ok, err)
	}
}

// TestMemoryGrantCancellation prevents the compiled view from bypassing cancellation.
func TestMemoryGrantCancellation(t *testing.T) {
	s := NewMemory()
	if _, err := s.Apply(t.Context(), "north", "owner", 0, Create("reader", "read"), Assign("alice", "reader")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if g, err := s.Grants(ctx, "north", "alice"); err != context.Canceled || g.Can("read") {
		t.Fatal(err)
	}
}
