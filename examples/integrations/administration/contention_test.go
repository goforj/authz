package main

import (
	"database/sql"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"goforj.dev/cache"
	"goforj.dev/orm"
)

// TestContendedMembership checks the exact decision at the returned revision
// while independent readers contend for the same member as the editor.
func TestContendedMembership(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "team.db")+"?_busy_timeout=5000&_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(8)
	source, err := ormrbac.Open(db, orm.Config{Dialect: orm.SQLite}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Apply(ctx, "team", "seed", 0,
		rbac.Create("viewer", "read"), rbac.Create("staff"),
		rbac.Inherit("staff", "viewer"), rbac.Assign("ann", "staff"),
	); err != nil {
		t.Fatal(err)
	}
	open := func(cfg rbac.CacheConfig) *rbac.Store {
		s, err := rbac.NewCached(ctx, source, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	writer := open(rbac.CacheConfig{Store: cache.NewMemoryStore(ctx), SingleWriter: true})
	clients := []*rbac.Store{
		writer,
		open(rbac.CacheConfig{Store: cache.NewMemoryStore(ctx)}),
		open(rbac.CacheConfig{Load: rbac.PerScope}),
		open(rbac.CacheConfig{Load: rbac.OnStartup, Scopes: []string{"team"}}),
	}
	var published atomic.Uint64
	published.Store(1)
	check := func(s *rbac.Store) {
		minimum := published.Load()
		m, err := s.Lookup(ctx, "team", "ann")
		phase := m.Revision % 4
		assigned := phase == 1 || phase == 2
		correctRoles := len(m.Roles) == 0
		if assigned {
			correctRoles = len(m.Roles) == 1 && m.Roles[0] == "staff"
		}
		if err != nil || m.Revision < minimum || !correctRoles ||
			m.Grants.Can("read") != assigned || m.Grants.Can("edit") != (phase == 2) {
			t.Errorf("minimum %d, got revision %d, roles %v, permissions %v, error %v", minimum, m.Revision, m.Roles, m.Grants.Permissions(), err)
		}
	}
	edit := writer.Scope("team").As("operator")
	changes := []rbac.Change{
		rbac.Grant("viewer", "edit"), rbac.Remove("ann", "staff"),
		rbac.Revoke("viewer", "edit"), rbac.Assign("ann", "staff"),
	}
	var readers sync.WaitGroup
	stop := make(chan struct{})
	defer func() {
		close(stop)
		readers.Wait()
	}()
	for _, s := range clients {
		check(s)
		for range 4 {
			readers.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						check(s)
					}
					if t.Failed() {
						return
					}
				}
			})
		}
	}
	for i := range 40 {
		if err := edit.Apply(ctx, published.Load(), changes[i%len(changes)]); err != nil {
			t.Fatal(err)
		}
		published.Add(1)
		for _, s := range clients {
			check(s)
		}
		if t.Failed() {
			return
		}
	}
}
