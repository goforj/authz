package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/examples/integrations/internal/redistest"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"goforj.dev/cache"
	"goforj.dev/orm"
)

// localContract exercises committed edits and an independent reader on the same durable tables.
func localContract(t *testing.T, db *sql.DB, dialect rbac.Dialect, adapter string, load rbac.LoadMode) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	prefix := fmt.Sprintf("local_%d_", time.Now().UnixNano())
	raw, err := openAdapter(db, dialect, prefix, adapter)
	must(err)
	must(raw.Migrate(ctx))
	defer dropTables(t, db, prefix)
	const scope = "north"
	_, err = raw.Apply(ctx, scope, "admin", 0, rbac.Create("reader", "read"), rbac.Create("staff"), rbac.Inherit("staff", "reader"), rbac.Assign("a", "staff"), rbac.Assign("b", "reader"))
	must(err)
	open := func(verify bool) *rbac.Store {
		s, err := openAdapter(db, dialect, prefix, adapter)
		must(err)
		cfg := rbac.CacheConfig{Load: load, SingleWriter: !verify}
		if load == rbac.OnStartup {
			cfg.Scopes = []string{scope}
		}
		if load == rbac.PerUser {
			cfg.Store = cache.NewMemoryStore(ctx)
		}
		cached, err := rbac.NewCached(ctx, s, cfg)
		must(err)
		return cached
	}
	writer, worker := open(false), open(true)
	check := func(s *rbac.Store, rev uint64, assigned, read, write bool) {
		t.Helper()
		member, err := s.Lookup(ctx, scope, "a")
		must(err)
		if member.Revision != rev || (len(member.Roles) > 0) != assigned || member.Grants.Can("read") != read || member.Grants.Can("write") != write {
			t.Fatalf("stale alice at revision %d: %+v", rev, member)
		}
		bob, err := s.Lookup(ctx, scope, "b")
		must(err)
		if bob.Revision != rev || len(bob.Roles) != 1 || bob.Grants.Can("write") || bob.Grants.Can("read") != (rev < 3) {
			t.Fatalf("stale bob: %+v", bob)
		}
	}
	for _, s := range []*rbac.Store{writer, worker} {
		check(s, 1, true, true, false)
	}
	editor := writer.Scope(scope).As("admin")
	must(editor.Grant(ctx, "staff", "write"))
	for _, s := range []*rbac.Store{writer, worker} {
		check(s, 2, true, true, true)
	}
	must(editor.Revoke(ctx, "reader", "read"))
	for _, s := range []*rbac.Store{writer, worker} {
		check(s, 3, true, false, true)
	}
	must(editor.Remove(ctx, "a", "staff"))
	if _, err := writer.Apply(ctx, scope, "admin", 3, rbac.Assign("a", "reader")); !errors.Is(err, authz.ErrConflict) {
		t.Fatal("stale form was accepted", err)
	}
	for _, s := range []*rbac.Store{writer, worker, open(false)} {
		check(s, 4, false, false, false)
	}
	must(editor.Apply(ctx, 4, rbac.Assign("a", "reader")))
	for _, s := range []*rbac.Store{writer, worker, open(false)} {
		check(s, 5, true, false, false)
	}
	// Prove that taking ownership of a transaction never publishes uncommitted access.
	session := orm.Open(db, orm.Config{Dialect: orm.Dialect(dialect), Table: func(_ string, logical string) (string, error) {
		return prefix + strings.TrimPrefix(logical, "authz_"), nil
	}})
	abort := errors.New("rollback")
	for _, outcome := range []error{abort, nil} {
		err = writer.Scope(scope).ExternalWrite(func() error {
			return session.Transaction(ctx, func(tx orm.DB) error {
				borrowed := ormrbac.New(tx)
				if _, err := rbac.NewCached(ctx, borrowed, rbac.CacheConfig{Load: rbac.PerScope}); err != rbac.ErrInvalid {
					t.Fatal("cached a borrowed session", err)
				}
				if err := borrowed.Scope(scope).As("signup").Assign(ctx, "a", "staff"); err != nil {
					return err
				}
				inside, err := borrowed.Grants(ctx, scope, "a")
				if err != nil || !inside.Can("write") {
					t.Fatal("missing own write", err)
				}
				check(writer, 5, true, false, false)
				return outcome
			})
		})
		if err != outcome {
			t.Fatal(err)
		}
		want := uint64(5)
		if outcome == nil {
			want = 6
		}
		for _, s := range []*rbac.Store{writer, worker, open(false)} {
			check(s, want, true, false, outcome == nil)
		}
	}
	// A role transfer changes two active users in one revision. Keep the
	// third user untouched, including in preloaded scopes.
	must(editor.Assign(ctx, "c", "staff"))
	must(editor.Apply(ctx, 7, rbac.Remove("a", "staff"), rbac.Assign("b", "staff"), rbac.Remove("b", "reader")))
	for _, s := range []*rbac.Store{writer, worker, open(false), raw} {
		for _, id := range []string{"a", "b", "c"} {
			member, err := s.Lookup(ctx, scope, id)
			must(err)
			if member.Revision != 8 || len(member.Roles) != 1 || member.Grants.Can("write") != (id != "a") {
				t.Fatalf("role transfer left %s with %+v", id, member)
			}
		}
	}
	if err := editor.Apply(ctx, 8, rbac.Remove("b", "staff"), rbac.Delete("staff")); !errors.Is(err, rbac.ErrInUse) {
		t.Fatal("deletion missed an assignment outside the batch", err)
	}
	prior, err := raw.At(ctx, scope, 7)
	must(err)
	if !prior.Allows("a", "write") || prior.Allows("b", "write") || !prior.Allows("c", "write") {
		t.Fatal("role transfer changed earlier decisions")
	}
	before, err := raw.At(ctx, scope, 2)
	must(err)
	if !before.Allows("a", "write") || !before.Allows("b", "read") {
		t.Fatal("lost prior decisions")
	}
}

// TestMembershipExpiry checks the default lifetime and a short expiry against GoForj memory storage.
func TestMembershipExpiry(t *testing.T) {
	ctx := t.Context()
	raw := rbac.NewMemory()
	if _, err := raw.Apply(ctx, "north", "admin", 0, rbac.Create("viewer", "read"), rbac.Assign("alice", "viewer")); err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{0, time.Millisecond} {
		observed := &recordingStore{Store: cache.NewMemoryStore(ctx)}
		s, err := rbac.NewCached(ctx, raw, rbac.CacheConfig{Store: observed, TTL: ttl})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			grants, err := s.Grants(ctx, "north", "alice")
			if err != nil || !grants.Can("read") {
				t.Fatal(err)
			}
			if ttl != 0 {
				time.Sleep(2 * ttl)
			}
		}
		if ttl == 0 && (observed.ttl != 15*time.Minute || observed.writes != 1) {
			t.Fatal("unexpected default", observed.ttl, observed.writes)
		}
		if ttl != 0 && (observed.ttl != ttl || observed.writes != 2) {
			t.Fatal("expired membership reused", observed.ttl, observed.writes)
		}
	}
}

type recordingStore struct {
	authzcache.Store
	key    string
	value  []byte
	ttl    time.Duration
	writes int
}

// Set records acknowledged writes so the recovery test can reproduce a prior cache state.
func (s *recordingStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	s.key, s.value, s.ttl = key, slices.Clone(value), ttl
	s.writes++
	return s.Store.Set(ctx, key, value, ttl)
}

// TestMembershipRecovery exercises an older Redis value after a committed removal in the same process.
func TestMembershipRecovery(t *testing.T) {
	addr := os.Getenv("AUTHZ_EXAMPLE_REDIS")
	if addr == "" {
		t.Skip("requires Redis")
	}
	store, _ := redistest.Open(t, addr)
	ctx := t.Context()
	cacheStore := &recordingStore{Store: store}
	s, err := rbac.NewCached(ctx, rbac.NewMemory(), rbac.CacheConfig{Store: cacheStore, SingleWriter: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, "north", "admin", 0, rbac.Create("reader", "read"), rbac.Assign("alice", "reader")); err != nil {
		t.Fatal(err)
	}
	if g, err := s.Grants(ctx, "north", "alice"); err != nil || !g.Can("read") {
		t.Fatal(err)
	}
	defer cacheStore.Delete(ctx, cacheStore.key)
	older := cacheStore.value
	if err := s.Scope("north").As("admin").Remove(ctx, "alice", "reader"); err != nil {
		t.Fatal(err)
	}
	if err := cacheStore.Store.Set(ctx, cacheStore.key, older, time.Minute); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if g, err := s.Grants(ctx, "north", "alice"); err != nil || g.Can("read") {
			t.Fatal("recovered stale membership", err)
		}
	}
	if cacheStore.writes != 3 {
		t.Fatal("expected initial, committed and recovery writes", cacheStore.writes)
	}
}

// TestMembershipBatchPublication updates each warm entry once, even when
// several changes in the same edit refer to that member.
func TestMembershipBatchPublication(t *testing.T) {
	ctx := t.Context()
	observed := &recordingStore{Store: cache.NewMemoryStore(ctx)}
	s, err := rbac.NewCached(ctx, rbac.NewMemory(), rbac.CacheConfig{Store: observed})
	if err != nil {
		t.Fatal(err)
	}
	editor := s.Scope("north").As("owner")
	if err := editor.Apply(ctx, 0, rbac.Create("reader", "read"), rbac.Create("editor", "edit"),
		rbac.Assign("a", "reader"), rbac.Assign("b", "reader")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if g, err := s.Grants(ctx, "north", id); err != nil || !g.Can("read") {
			t.Fatal(id, err)
		}
	}
	if err := editor.Apply(ctx, 1, rbac.Remove("a", "reader"), rbac.Remove("b", "reader"),
		rbac.Assign("a", "editor"), rbac.Assign("b", "editor"), rbac.Assign("c", "editor")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if g, err := s.Grants(ctx, "north", id); err != nil || g.Can("read") || !g.Can("edit") {
			t.Fatal(id, err)
		}
	}
	if observed.writes != 4 {
		t.Fatalf("expected two fills and two updates, got %d writes", observed.writes)
	}
	if g, err := s.Grants(ctx, "north", "c"); err != nil || !g.Can("edit") || observed.writes != 5 {
		t.Fatal("cold member was not loaded on demand", observed.writes, err)
	}
}
