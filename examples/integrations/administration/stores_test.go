package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/authzcache"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
)

// TestStores checks independent database pools and a real restart for each SQL dialect.
func TestStores(t *testing.T) {
	memory := authzadmin.NewMemory()
	t.Run("memory", func(t *testing.T) { contract(t, memory, memory, func() *authzadmin.Store { return memory }) })
	for _, tc := range []struct {
		dialect     authzadmin.Dialect
		driver, dsn string
	}{
		{authzadmin.SQLite, "sqlite3", filepath.Join(t.TempDir(), "roles.db") + "?_busy_timeout=5000"},
		{authzadmin.MySQL, "mysql", os.Getenv("AUTHZ_MYSQL_DSN")},
		{authzadmin.Postgres, "pgx", os.Getenv("AUTHZ_POSTGRES_DSN")},
	} {
		t.Run(string(tc.dialect), func(t *testing.T) {
			if tc.dsn == "" {
				t.Skip("no database configured")
			}
			open := func() *authzadmin.Store {
				db, err := sql.Open(tc.driver, tc.dsn)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				store, err := authzadmin.NewSQL(db, tc.dialect)
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			contract(t, open(), open(), open)
		})
	}
}

// contract exercises the same admin operations and audit history for all stores.
func contract(t *testing.T, a, b *authzadmin.Store, reopen func() *authzadmin.Store) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	scope := fmt.Sprintf("North-%d", time.Now().UnixNano())
	for _, store := range []*authzadmin.Store{a, b} {
		if err := store.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	store := cache.NewMemoryStore(ctx)
	if addr := os.Getenv("AUTHZ_EXAMPLE_REDIS"); addr != "" {
		client := redis.NewClient(&redis.Options{Addr: addr})
		defer client.Close()
		store = rediscache.New(rediscache.Config{Client: client})
	}
	directory, err := authzcache.New(store, "admin-contract", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := a.Apply(ctx, scope, "pat", 0, authzadmin.Create("viewer", "read"), authzadmin.Create("editor", "rename"), authzadmin.Inherit("editor", "viewer"), authzadmin.Assign("alice", "editor"))
	if err != nil || !initial.Allows("alice", "read") {
		t.Fatal(err)
	}
	prior, err := b.CachedGrants(ctx, directory, scope, "alice")
	if err != nil || !prior.Can("read") {
		t.Fatal("cold lookup", err)
	}
	other, err := b.Read(ctx, "n"+scope[1:])
	if err != nil || other.Revision() != 0 {
		t.Fatal("scope collision", err)
	}
	if _, err := b.Apply(ctx, scope, "pat", 1, authzadmin.Remove("alice", "editor"), authzadmin.Assign("alice", "missing")); !errors.Is(err, authz.ErrUnknownRole) {
		t.Fatal(err)
	}
	view, err := b.Read(ctx, scope)
	if err != nil || view.Revision() != 1 || len(view.Explain("alice", "read").Path) != 2 {
		t.Fatal("partial update", err)
	}
	results := make(chan error, 2)
	for _, store := range []*authzadmin.Store{a, b} {
		go func() {
			_, err := store.Apply(ctx, scope, "kim", 1, authzadmin.Revoke("viewer", "read"))
			results <- err
		}()
	}
	x, y := <-results, <-results
	if !(x == nil && y == authz.ErrConflict || y == nil && x == authz.ErrConflict) {
		t.Fatal("writers", x, y)
	}
	fresh := reopen()
	if err := directory.PutGrants(ctx, scope, "alice", 1, prior); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		g, err := fresh.CachedGrants(ctx, directory, scope, "alice")
		if err != nil || g.Can("read") || !g.Can("rename") {
			t.Fatal("stale grant", err)
		}
	}
	current, err := fresh.Read(ctx, scope)
	if err != nil || current.Revision() != 2 || current.Actor() != "kim" || current.Allows("alice", "read") || !current.Allows("alice", "rename") {
		t.Fatal("revocation", err)
	}
	old, err := fresh.At(ctx, scope, 1)
	if err != nil || old.Actor() != "pat" || !old.Allows("alice", "read") {
		t.Fatal("audit", err)
	}
	if _, err := fresh.At(ctx, scope, 3); err != authzadmin.ErrNotFound {
		t.Fatal(err)
	}
}
