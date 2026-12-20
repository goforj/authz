package main

import (
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
	"goforj.dev/orm"
)

// TestProcessRevocation checks a warm reader across a commit from a separate process.
func TestProcessRevocation(t *testing.T) {
	dsn, addr := os.Getenv("AUTHZ_POSTGRES_DSN"), os.Getenv("AUTHZ_EXAMPLE_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("requires PostgreSQL and Redis")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	roles, err := ormrbac.Open(db, orm.Config{Dialect: orm.Postgres}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if scope := os.Getenv("AUTHZ_PROCESS_SCOPE"); scope != "" {
		if err := roles.Scope(scope).As("operator").Remove(ctx, "alice", "editor"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := roles.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	scope := fmt.Sprintf("process-%d", time.Now().UnixNano())
	if _, err := roles.Apply(ctx, scope, "operator", 0, rbac.Create("editor", "edit"), rbac.Assign("alice", "editor")); err != nil {
		t.Fatal(err)
	}
	connect := func() (*rbac.Store, *redis.Client) {
		client := redis.NewClient(&redis.Options{Addr: addr})
		cached, err := roles.WithCache(rediscache.New(rediscache.Config{Client: client}), scope, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return cached, client
	}
	local, err := rbac.NewCached(ctx, roles, rbac.CacheConfig{Store: cache.NewMemoryStore(ctx)})
	if err != nil {
		t.Fatal(err)
	}
	if g, err := local.Grants(ctx, scope, "alice"); err != nil || !g.Can("edit") {
		t.Fatal("local warmup", err)
	}
	coordinated, err := rbac.NewCached(ctx, roles, rbac.CacheConfig{Store: cache.NewMemoryStore(ctx), SingleWriter: true})
	if err != nil {
		t.Fatal(err)
	}
	if g, err := coordinated.Grants(ctx, scope, "alice"); err != nil || !g.Can("edit") {
		t.Fatal("coordinated warmup", err)
	}
	reader, client := connect()
	for range 2 {
		if g, err := reader.Grants(ctx, scope, "alice"); err != nil || !g.Can("edit") {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessRevocation$")
	cmd.Env = append(os.Environ(), "AUTHZ_PROCESS_SCOPE="+scope)
	if err := coordinated.Scope(scope).ExternalWrite(func() error {
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("writer: %w, %s", err, out)
		}
		if g, err := coordinated.Grants(ctx, scope, "alice"); err != nil || g.Can("edit") {
			t.Fatal("denial during coordination", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if g, err := coordinated.Grants(ctx, scope, "alice"); err != nil || g.Can("edit") {
		t.Fatal("coordinated revocation", err)
	}
	if g, err := reader.Grants(ctx, scope, "alice"); err != nil || g.Can("edit") {
		t.Fatal("revocation", err)
	}
	if g, err := local.Grants(ctx, scope, "alice"); err != nil || g.Can("edit") {
		t.Fatal("local missed peer commit", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if g, err := reader.Grants(ctx, scope, "alice"); err == nil || g.Can("edit") {
		t.Fatal("closed cache client", err)
	}
	fresh, reconnected := connect()
	defer reconnected.Close()
	if g, err := fresh.Grants(ctx, scope, "alice"); err != nil || g.Can("edit") {
		t.Fatal("reconnect", err)
	}
}
