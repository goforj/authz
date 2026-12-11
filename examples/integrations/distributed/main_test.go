package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
)

// TestStores checks identical policies with a shared memory store or independent Redis clients.
func TestStores(t *testing.T) {
	ctx := context.Background()
	mem := cache.NewMemoryStore(ctx)
	checkStore(t, mem, mem)
	if addr := os.Getenv("AUTHZ_EXAMPLE_REDIS"); addr != "" {
		a := redis.NewClient(&redis.Options{Addr: addr})
		defer a.Close()
		b := redis.NewClient(&redis.Options{Addr: addr})
		defer b.Close()
		checkStore(t, rediscache.New(rediscache.Config{Client: a}), rediscache.New(rediscache.Config{Client: b}))
	}
}

// checkStore exercises assignment revocation and grant replacement through another reader.
func checkStore(t *testing.T, writer, reader authzcache.Store) {
	ctx := context.Background()
	name := fmt.Sprintf("test-%d", time.Now().UnixNano())
	a, err := authzcache.New(writer, name, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b, err := authzcache.New(reader, name, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c := authz.Catalog{Permissions: []authz.Permission{"device:read"}, Roles: map[authz.Role][]authz.Permission{"viewer": {"device:read"}}}
	if err := a.PutCatalog(ctx, "north", c); err != nil {
		t.Fatal(err)
	}
	if err := a.PutRoles(ctx, "north", "alice", []authz.Role{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := read(ctx, b, "north", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := read(ctx, b, "south", "alice"); err != authzcache.ErrMiss {
		t.Fatal(err)
	}
	if err := a.PutCatalog(ctx, "north", authz.Catalog{}); err != nil {
		t.Fatal(err)
	}
	if err := read(ctx, b, "north", "alice"); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := a.PutCatalog(ctx, "north", c); err != nil {
		t.Fatal(err)
	}
	if err := a.PutRoles(ctx, "north", "alice", nil); err != nil {
		t.Fatal(err)
	}
	if err := read(ctx, b, "north", "alice"); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := a.Forget(ctx, "north", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := read(ctx, b, "north", "alice"); err != authzcache.ErrMiss {
		t.Fatal(err)
	}
}
