package authzcache

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goforj/authz"
)

type memory map[string][]byte

// Get simulates cancellation and cache misses separately.
func (m memory) Get(ctx context.Context, k string) ([]byte, bool, error) {
	b, ok := m[k]
	return b, ok, ctx.Err()
}

// Set keeps the bytes for corruption and isolation tests.
func (m memory) Set(_ context.Context, k string, b []byte, _ time.Duration) error {
	m[k] = b
	return nil
}

// Delete evicts the entry immediately.
func (m memory) Delete(_ context.Context, k string) error { delete(m, k); return nil }

// TestDirectory checks isolation and visibility through two independent readers.
func TestDirectory(t *testing.T) {
	ctx := context.Background()
	m := memory{}
	a, err := New(m, "app", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New(m, "app", time.Minute)
	other, _ := New(m, "other", time.Minute)
	c := authz.Catalog{Permissions: []authz.Permission{"read"}, Roles: map[authz.Role][]authz.Permission{"r": {"read"}}}
	if err := a.PutCatalog(ctx, "a", c); err != nil {
		t.Fatal(err)
	}
	if err := a.PutRoles(ctx, "a", "catalog", []authz.Role{"r"}); err != nil {
		t.Fatal(err)
	}
	roles, err := b.Roles(ctx, "a", "catalog")
	if err != nil {
		t.Fatal(err)
	}
	s, err := b.Catalog(ctx, "a")
	if err != nil || !s.Allows(roles, "read") {
		t.Fatal(err)
	}
	if _, err := other.Catalog(ctx, "a"); err != ErrMiss {
		t.Fatal("namespace")
	}
	if _, err := b.Roles(ctx, "b", "catalog"); err != ErrMiss {
		t.Fatal("scope")
	}
	if err := a.Forget(ctx, "a", "catalog"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Roles(ctx, "a", "catalog"); err != ErrMiss {
		t.Fatal("eviction")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := a.Catalog(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestInvalid checks malformed cache input and validation before publication.
func TestInvalid(t *testing.T) {
	ctx := context.Background()
	m := memory{}
	if _, err := New(m, "app", 0); err == nil {
		t.Fatal("expiry")
	}
	a, _ := New(m, "app", time.Second)
	if a.PutRoles(ctx, "", "x", nil) == nil || a.Forget(ctx, "", "x") == nil {
		t.Fatal("scope")
	}
	if _, err := a.Roles(ctx, "a", ""); err == nil {
		t.Fatal("subject")
	}
	for _, roles := range [][]authz.Role{{" "}, make([]authz.Role, 16385), make([]authz.Role, 16384)} {
		if len(roles) == 16384 {
			for i := range roles {
				roles[i] = authz.Role(strings.Repeat("x", 256))
			}
		}
		if a.PutRoles(ctx, "a", "x", roles) == nil {
			t.Fatal("bad roles")
		}
	}
	if a.PutCatalog(ctx, "a", authz.Catalog{Permissions: []authz.Permission{""}}) == nil {
		t.Fatal("permission")
	}
	k, _ := a.key("a", "catalog")
	for _, v := range []string{"{", "[ \"x\" ]", "[\"\"]", strings.Repeat("x", maxBytes+1)} {
		m[k] = []byte(v)
		if _, err := a.Roles(ctx, "a", "catalog"); err == nil {
			t.Fatal("corrupt membership")
		}
	}
	m[k+":catalog"] = []byte(`{"Permissions":[""],"Roles":null}`)
	if _, err := a.Catalog(ctx, "a"); err == nil {
		t.Fatal("corrupt catalog")
	}
}

// TestRevisionIsolation simulates a delayed cache fill after a committed revocation.
func TestRevisionIsolation(t *testing.T) {
	ctx := context.Background()
	store := memory{}
	d, _ := New(store, "app", time.Minute)
	before, _ := authz.NewGrants("read")
	if err := d.PutGrants(ctx, "north", "alice", 2, authz.Grants{}); err != nil {
		t.Fatal(err)
	}
	if err := d.PutGrants(ctx, "north", "alice", 1, before); err != nil {
		t.Fatal(err)
	}
	g, err := d.Grants(ctx, "north", "alice", 2)
	if err != nil || g.Allows("read") {
		t.Fatal("stale read", err)
	}
	g, err = d.Grants(ctx, "north", "alice", 1)
	if err != nil || !g.Allows("read") {
		t.Fatal("lost revision", err)
	}
	for _, miss := range []struct {
		scope, user string
		version     uint64
	}{{"north", "alice", 3}, {"south", "alice", 1}, {"north", "bob", 1}} {
		g, err = d.Grants(ctx, miss.scope, miss.user, miss.version)
		if err != ErrMiss || g.Allows("read") {
			t.Fatal(miss, err)
		}
	}
	if _, err := d.Grants(ctx, "north", "alice", 0); err != errRevision {
		t.Fatal(err)
	}
	if err := d.PutGrants(ctx, "north", "alice", 0, before); err != errRevision {
		t.Fatal(err)
	}
}

// TestCanceled prevents a store that ignores cancellation from changing assignments.
func TestCanceled(t *testing.T) {
	m := memory{}
	d, _ := New(m, "app", time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.PutRoles(ctx, "scope", "alice", nil); err != context.Canceled {
		t.Fatal(err)
	}
	if err := d.Forget(ctx, "scope", "alice"); err != context.Canceled {
		t.Fatal(err)
	}
	if len(m) != 0 {
		t.Fatal("store mutated")
	}
}

type unavailable struct{ memory }

// Get models a transport failure even if a driver returns bytes with the error.
func (unavailable) Get(context.Context, string) ([]byte, bool, error) {
	return []byte(`["admin"]`), true, context.DeadlineExceeded
}

// TestUnavailable distinguishes a failed lookup from a miss or a denial.
func TestUnavailable(t *testing.T) {
	d, _ := New(unavailable{}, "app", time.Minute)
	grants, err := d.Grants(context.Background(), "north", "alice", 1)
	if err != context.DeadlineExceeded || grants.Allows("admin") {
		t.Fatal("masked failure", err)
	}
}

// canceledRead simulates a cache driver returning a value after the request ends.
type canceledRead struct {
	memory
	cancel context.CancelFunc
}

// Get cancels the caller after reading an otherwise valid grant.
func (c canceledRead) Get(ctx context.Context, key string) ([]byte, bool, error) {
	data, ok, err := c.memory.Get(ctx, key)
	c.cancel()
	return data, ok, err
}

// TestLateCacheHit keeps canceled directory reads from yielding usable permissions.
func TestLateCacheHit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d, err := New(canceledRead{memory{}, cancel}, "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := authz.NewGrants("read")
	if err != nil {
		t.Fatal(err)
	}
	if err = d.PutGrants(ctx, "north", "alice", 1, allowed); err != nil {
		t.Fatal(err)
	}
	got, err := d.Grants(ctx, "north", "alice", 1)
	if err != context.Canceled || got.Can("read") {
		t.Fatal(got, err)
	}
}

// TestDirectoryKeyCompatibility keeps existing memory and Redis entries readable after a rolling update.
func TestDirectoryKeyCompatibility(t *testing.T) {
	for _, name := range []string{"north", "本社", strings.Repeat("x", 256)} {
		d, err := New(memory{}, name, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("authz:v1:%x", sha256.Sum256([]byte(name+"\x00"+name+"\x00"+name)))
		if key, err := d.key(name, name); err != nil || key != want {
			t.Fatalf("changed the directory key: %q, %v", key, err)
		}
	}
}
