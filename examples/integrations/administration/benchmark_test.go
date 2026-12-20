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
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
	"goforj.dev/orm"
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
	memory := authzadmin.NewMemory()
	if _, err := memory.Apply(ctx, "bench", "setup", 0, changes...); err != nil {
		b.Fatal(err)
	}
	native, err := ormrbac.Open(db, orm.Config{Dialect: orm.SQLite}, "authz_")
	if err != nil {
		b.Fatal(err)
	}
	for name, source := range map[string]*authzadmin.Store{"orm": native, "memory": memory} {
		for _, cached := range []bool{false, true} {
			roles := source
			label := name
			if cached {
				label += "-cache"
				roles, err = source.WithCache(cache.NewMemoryStore(b.Context()), label, time.Minute)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.Run(label, func(b *testing.B) {
				for b.Loop() {
					g, err := roles.Grants(ctx, "bench", "42")
					if err != nil || !g.Can("read") {
						b.Fatal(err)
					}
				}
			})
		}
	}
	for _, tc := range []struct {
		name string
		cfg  rbac.CacheConfig
	}{
		{"per-user", rbac.CacheConfig{Store: cache.NewMemoryStore(b.Context()), SingleWriter: true}},
		{"per-user-checked", rbac.CacheConfig{Store: cache.NewMemoryStore(b.Context())}},
		{"per-scope", rbac.CacheConfig{Load: rbac.PerScope, SingleWriter: true}},
		{"on-startup", rbac.CacheConfig{Load: rbac.OnStartup, Scopes: []string{"bench"}, SingleWriter: true}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			roles, err := rbac.NewCached(ctx, native, tc.cfg)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := roles.Grants(ctx, "bench", "42"); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				g, err := roles.Grants(ctx, "bench", "42")
				if err != nil || !g.Can("read") {
					b.Fatal(err)
				}
			}
		})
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

// BenchmarkRoleEdit measures one scoped permission change as membership grows.
// Use a fixed iteration count so each run accumulates the same revision history.
func BenchmarkRoleEdit(b *testing.B) {
	for _, size := range []int{10, 1000, 10000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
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
			for i := range size {
				changes = append(changes, authzadmin.Assign(fmt.Sprint(i), "viewer"))
			}
			if _, err = store.Apply(ctx, "bench", "setup", 0, changes...); err != nil {
				b.Fatal(err)
			}
			editor := store.Scope("bench").As("pat")
			add := true
			b.ReportAllocs()
			for b.Loop() {
				if add {
					err = editor.Grant(ctx, "viewer", "export")
				} else {
					err = editor.Revoke(ctx, "viewer", "export")
				}
				if err != nil {
					b.Fatal(err)
				}
				add = !add
			}
			view, err := store.Read(ctx, "bench")
			if err != nil || len(view.Subjects()) != size || view.Allows("0", "export") == add {
				b.Fatal("membership or grant changed unexpectedly", err)
			}
		})
	}
}
