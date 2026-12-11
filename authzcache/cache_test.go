package authzcache

import (
	"context"
	"errors"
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
