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

// TestRedisExpiry verifies that expiry and transport failures cannot revive a cached grant.
func TestRedisExpiry(t *testing.T) {
	addr := os.Getenv("AUTHZ_EXAMPLE_REDIS")
	if addr == "" {
		t.Skip("set AUTHZ_EXAMPLE_REDIS to run the expiry check")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { client.Close() })
	directory, err := authzcache.New(rediscache.New(rediscache.Config{Client: client}), fmt.Sprintf("expiry-%d", time.Now().UnixNano()), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	grants, err := authz.NewGrants("read")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.PutGrants(ctx, "north", "alice", 1, grants); err != nil {
		t.Fatal(err)
	}
	first, err := directory.Grants(ctx, "north", "alice", 1)
	if err != nil || !first.Allows("read") {
		t.Fatal("initial lookup", err)
	}
	for {
		current, err := directory.Grants(ctx, "north", "alice", 1)
		if err == authzcache.ErrMiss && !current.Allows("read") {
			break
		}
		if err != nil || ctx.Err() != nil {
			t.Fatal("expected expiry", err, ctx.Err())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	failed, err := directory.Grants(ctx, "north", "alice", 1)
	if err == nil || err == authzcache.ErrMiss || failed.Allows("read") {
		t.Fatal("masked transport failure", err)
	}
}
