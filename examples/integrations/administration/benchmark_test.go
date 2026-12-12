package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/authzcache"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
)

// BenchmarkGrants compares a pinned view with per-operation lookups for the same SQLite scope.
func BenchmarkGrants(b *testing.B) {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := authzadmin.NewSQL(db, authzadmin.SQLite)
	if err != nil {
		b.Fatal(err)
	}
	if err = store.Migrate(ctx); err != nil {
		b.Fatal(err)
	}
	changes := []authzadmin.Change{authzadmin.Create("viewer", "read")}
	for i := range 1000 {
		changes = append(changes, authzadmin.Assign(fmt.Sprint(i), "viewer"))
	}
	view, err := store.Apply(ctx, "bench", "setup", 0, changes...)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("pinned", func(b *testing.B) {
		for b.Loop() {
			if !view.Allows("42", "read") {
				b.Fatal("denied")
			}
		}
	})
	b.Run("sql", func(b *testing.B) {
		for b.Loop() {
			g, err := store.Grants(ctx, "bench", "42")
			if err != nil || !g.Can("read") {
				b.Fatal(err)
			}
		}
	})
	stores := map[string]authzcache.Store{"memory": cache.NewMemoryStore(ctx)}
	if addr := os.Getenv("AUTHZ_EXAMPLE_REDIS"); addr != "" {
		client := redis.NewClient(&redis.Options{Addr: addr})
		defer client.Close()
		stores["redis"] = rediscache.New(rediscache.Config{Client: client})
	}
	for name, c := range stores {
		d, err := authzcache.New(c, fmt.Sprintf("bench-%d", time.Now().UnixNano()), time.Minute)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("sql-"+name, func(b *testing.B) {
			if _, err := store.CachedGrants(ctx, d, "bench", "42"); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				g, err := store.CachedGrants(ctx, d, "bench", "42")
				if err != nil || !g.Can("read") {
					b.Fatal(err)
				}
			}
		})
	}
}
