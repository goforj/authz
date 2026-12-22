package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/rbac/internal/driver"
)

// localFixture creates an isolated cache driver so tests exercise the same wire format as generated Apps.
func localFixture() *testCache { return &testCache{data: map[string][]byte{}} }

// requireMember checks role names and grants against the same committed revision.
func requireMember(t *testing.T, s *Store, subject string, rev uint64, roles []authz.Role, keys ...authz.Permission) {
	t.Helper()
	m, err := s.Lookup(t.Context(), "north", subject)
	if err != nil || m.Revision != rev || !slices.Equal(m.Roles, roles) || !slices.Equal(m.Grants.Permissions(), keys) {
		t.Fatalf("lookup %q: %+v %v", subject, m, err)
	}
	if len(m.Roles) > 0 {
		m.Roles[0] = "mutated"
	}
	g, err := s.Grants(t.Context(), "north", subject)
	if err != nil || !slices.Equal(g.Permissions(), keys) {
		t.Fatalf("grants %q: %v %v", subject, g, err)
	}
}

// TestLocalModes exercises grants, inheritance, empty roles and both write APIs in every mode.
func TestLocalModes(t *testing.T) {
	for _, mode := range []LoadMode{PerUser, PerScope, OnStartup} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			ctx := t.Context()
			source := NewMemory()
			cfg := CacheConfig{Load: mode, Store: localFixture()}
			if mode == OnStartup {
				cfg.Scopes = []string{"north", "south"}
			}
			s, err := NewCached(ctx, source, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if (s.local.find("north") != nil) != (mode == OnStartup) {
				t.Fatal("unexpected eager load")
			}
			requireMember(t, s, "ann", 0, nil)
			edit := s.Scope("north").As("editor")
			_, err = s.Apply(ctx, "north", "admin", 0, Create("member"), Create("reader", "read"), Inherit("member", "reader"), Assign("ann", "member"), Assign("bob", "reader"))
			if err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 1, []authz.Role{"member"}, "read")
			requireMember(t, s, "bob", 1, []authz.Role{"reader"}, "read")
			if err = edit.Revoke(ctx, "reader", "read"); err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 2, []authz.Role{"member"})
			if err = edit.Grant(ctx, "member", "write"); err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 3, []authz.Role{"member"}, "write")
			requireMember(t, s, "bob", 3, []authz.Role{"reader"})
			if err = edit.Remove(ctx, "ann", "member"); err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 4, nil)
			if err = edit.Assign(ctx, "ann", "reader", "member"); err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 5, []authz.Role{"reader", "member"}, "write")
			if _, err = s.Apply(ctx, "north", "admin", 4, Remove("ann", "member")); err != authz.ErrConflict {
				t.Fatal(err)
			}
			if err = edit.DeleteRole(ctx, "member"); err != ErrInUse {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 5, []authz.Role{"reader", "member"}, "write")
			if _, err = s.Apply(ctx, "north", "admin", 5, Revoke("member", "write"), Grant("reader", "read"), Remove("ann", "member"), Assign("bob", "member")); err != nil {
				t.Fatal(err)
			}
			requireMember(t, s, "ann", 6, []authz.Role{"reader"}, "read")
			requireMember(t, s, "bob", 6, []authz.Role{"reader", "member"}, "read")
			if g, err := s.Grants(ctx, "south", "ann"); err != nil || g.Can("read") {
				t.Fatal(err)
			}
			requireMember(t, source, "ann", 6, []authz.Role{"reader"}, "read")
			if _, err := s.WithCache(localFixture(), "other", time.Minute); err != ErrInvalid {
				t.Fatal(err)
			}
			if _, err := NewCached(ctx, s, cfg); err != ErrInvalid {
				t.Fatal(err)
			}
		})
	}
}

// TestLocalConfiguration prevents accidentally selecting bulk mode or sharing uncommitted data.
func TestLocalConfiguration(t *testing.T) {
	ctx := t.Context()
	source := NewMemory()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewCached(canceled, source, CacheConfig{}); err != context.Canceled {
		t.Fatal(err)
	}
	for _, cfg := range []CacheConfig{
		{}, {MaxUsers: -1, Store: localFixture()}, {Load: PerScope, MaxUsers: 1}, {Load: 9}, {Load: OnStartup}, {Load: PerScope, TTL: time.Minute}, {Load: PerScope, Scopes: []string{"north"}},
		{Load: OnStartup, Scopes: []string{"north", "north"}}, {Load: OnStartup, Scopes: []string{" "}},
		{Load: OnStartup, Scopes: make([]string, maxLocalScopes+1)}, {Store: localFixture(), TTL: -1},
	} {
		if _, err := NewCached(ctx, source, cfg); err == nil {
			t.Fatalf("accepted invalid config: %v", cfg.Load)
		}
	}
	shared, _ := source.WithCache(localFixture(), "other", time.Minute)
	if _, err := NewCached(ctx, shared, CacheConfig{Load: PerScope}); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := NewCached(ctx, NewStore(&testDriver{borrowed: true}), CacheConfig{Load: PerScope}); err != ErrInvalid {
		t.Fatal(err)
	}
	s, err := NewCached(ctx, source, CacheConfig{Load: OnStartup, Scopes: []string{"north"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range [][2]string{{"", "a"}, {"north", ""}, {"south", "a"}} {
		if _, err := s.Lookup(ctx, keys[0], keys[1]); err != ErrInvalid {
			t.Fatal(err)
		}
	}
	if _, err := s.Grants(canceled, "north", "ann"); err != context.Canceled {
		t.Fatal(err)
	}
}

// TestStartupPreflight rejects invalid configuration before consulting the database.
func TestStartupPreflight(t *testing.T) {
	source, d := observedStore(t)
	d.loadErr = outage
	for _, cfg := range []CacheConfig{
		{Load: OnStartup, Scopes: []string{"north", "north"}},
		{Load: OnStartup, Scopes: []string{"north", " "}},
		{Load: PerUser, Store: localFixture(), Scopes: []string{"north"}},
	} {
		if _, err := NewCached(t.Context(), source, cfg); err != ErrInvalid || d.loads.Load() != 0 {
			t.Fatal("invalid settings performed I/O", err, d.loads.Load())
		}
	}
}

type observedDriver struct {
	testDriver
	loads, bulk, heads, points            atomic.Int64
	loadErr, headErr, pointErr, appendErr error
	delayed                               chan struct{}
	resume                                chan struct{}
	mu                                    sync.Mutex
}

// Head distinguishes freshness checks from actual membership reads.
func (d *observedDriver) Head(context.Context, string) (uint64, error) {
	d.heads.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rev, d.headErr
}

// Load projects only requested memberships, as the real SQL and ORM stores do.
func (d *observedDriver) Load(_ context.Context, _ string, _ uint64, m driver.Membership) (uint64, driver.Record, error) {
	d.loads.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	rec := d.record
	rec.Members = map[string][]authz.Role{}
	for batch := range m.Batches {
		if batch == nil {
			d.bulk.Add(1)
			maps.Copy(rec.Members, d.record.Members)
		}
		for _, user := range batch {
			if roles, ok := d.record.Members[user]; ok {
				rec.Members[user] = roles
			}
		}
	}
	return d.rev, rec, d.loadErr
}

// Assignments permits deterministic revocation while an older lookup is outstanding.
func (d *observedDriver) Assignments(_ context.Context, _ string, _ uint64, subject string) ([]authz.Role, error) {
	first := d.points.Add(1) == 1
	d.mu.Lock()
	roles := d.record.Members[subject]
	d.mu.Unlock()
	if first && d.delayed != nil {
		close(d.delayed)
		<-d.resume
	}
	return roles, d.pointErr
}

// Append simulates a lost commit acknowledgement after the new revision becomes durable.
func (d *observedDriver) Append(_ context.Context, _ string, n uint64, before, after driver.Record) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	members := maps.Clone(d.record.Members)
	if members == nil {
		members = make(map[string][]authz.Role)
	}
	for subject := range before.Members {
		delete(members, subject)
	}
	maps.Copy(members, after.Members)
	after.Members = members
	d.rev = n
	d.record = after
	return d.appendErr
}

// observedStore starts with one assignment to a role that can be revoked.
func observedStore(t *testing.T) (*Store, *observedDriver) {
	t.Helper()
	d := new(observedDriver)
	s := NewStore(d)
	if _, err := s.Apply(t.Context(), "north", "admin", 0, Create("reader", "read"), Assign("ann", "reader")); err != nil {
		t.Fatal(err)
	}
	d.loads.Store(0)
	d.bulk.Store(0)
	return s, d
}

// TestLocalQueryBudget checks first-use breadth, warm reads and targeted publication.
func TestLocalQueryBudget(t *testing.T) {
	for _, mode := range []LoadMode{PerUser, PerScope, OnStartup} {
		source, d := observedStore(t)
		cfg := CacheConfig{SingleWriter: true, Store: localFixture(), Load: mode}
		if mode == OnStartup {
			cfg.Scopes = []string{"north"}
		}
		s, err := NewCached(t.Context(), source, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if (d.loads.Load() == 1) != (mode == OnStartup) {
			t.Fatal("constructor unexpectedly touched storage")
		}
		for range 20 {
			requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
			requireMember(t, s, "bob", 1, nil)
		}
		if d.loads.Load() != 1 || d.heads.Load() != 0 {
			t.Fatalf("warm reads hit storage: %d/%d", d.loads.Load(), d.heads.Load())
		}
		if mode == PerUser {
			if d.bulk.Load() != 0 || d.points.Load() != 2 {
				t.Fatal("expected two point reads")
			}
		} else if d.bulk.Load() != 1 || d.points.Load() != 0 {
			t.Fatal("expected one scope read")
		}
		if err := s.Scope("north").As("a").Assign(t.Context(), "bob", "reader"); err != nil {
			t.Fatal(err)
		}
		if err := s.Scope("north").As("a").Grant(t.Context(), "reader", "write"); err != nil {
			t.Fatal(err)
		}
		if err := s.Scope("north").As("a").Remove(t.Context(), "ann", "reader"); err != nil {
			t.Fatal(err)
		}
		before := d.loads.Load() + d.points.Load()
		requireMember(t, s, "bob", 4, []authz.Role{"reader"}, "read", "write")
		requireMember(t, s, "ann", 4, nil)
		if d.loads.Load()+d.points.Load() != before {
			t.Fatal("commit caused a second lookup")
		}
	}
}

// TestLocalSQL verifies point reads and failures through the direct SQL backend.
func TestLocalSQL(t *testing.T) {
	ctx := t.Context()
	fake := &script{head: 1, actor: "admin"}
	db := sql.OpenDB(fake)
	defer db.Close()
	s, err := NewSQL(db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := s.assignments(ctx, "north", 1, "alice")
	if err != nil || !slices.Equal(roles, []authz.Role{"editor"}) {
		t.Fatal(roles, err)
	}
	fake.fail = "authz_subject_roles"
	if _, err = s.assignments(ctx, "north", 1, "alice"); !errors.Is(err, outage) {
		t.Fatal(err)
	}
}

// TestLocalErrors ensures storage failures never become warm grants.
func TestLocalErrors(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	d.loadErr = outage
	if _, err := source.Lookup(ctx, "north", "ann"); err != outage {
		t.Fatal(err)
	}
	if _, err := NewCached(ctx, source, CacheConfig{Load: OnStartup, Scopes: []string{"north"}}); err != outage {
		t.Fatal(err)
	}
	cache := localFixture()
	s, err := NewCached(ctx, source, CacheConfig{SingleWriter: true, Store: cache})
	if err != nil {
		t.Fatal(err)
	}
	denied := func(want error) {
		t.Helper()
		m, err := s.Lookup(ctx, "north", "ann")
		if !errors.Is(err, want) || m.Grants.Can("read") || len(m.Roles) != 0 {
			t.Fatalf("unexpected result %+v %v", m, err)
		}
	}
	denied(outage)
	d.loadErr = nil
	d.pointErr = outage
	denied(outage)
	d.pointErr = nil
	cache.failure = outage
	denied(outage)
	cache.failure = nil
	d.record.Members["ann"] = []authz.Role{"unknown"}
	denied(authz.ErrUnknownRole)
	d.record.Members["ann"] = []authz.Role{"reader"}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	current := s.local.find("north").current.Load()
	if err := s.local.directory.PutRoles(ctx, current.namespace, "ann", []authz.Role{"unknown"}); err != nil {
		t.Fatal(err)
	}
	denied(authz.ErrUnknownRole)
	cache.failure = outage
	if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	if s.local.find("north").current.Load() != nil {
		t.Fatal("reused a failed publication")
	}
	cache.failure = nil
	requireMember(t, s, "ann", 2, nil)
	d.appendErr = outage
	if err := s.Scope("north").As("admin").Assign(ctx, "ann", "reader"); err != outage {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 3, []authz.Role{"reader"}, "read")
	if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != outage {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 4, nil)
}

// TestLocalExternalWriter distinguishes a peer revision from a local write-through.
func TestLocalExternalWriter(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	s, err := NewCached(ctx, source, CacheConfig{Store: localFixture()})
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	if d.heads.Load() != 2 || d.points.Load() != 1 {
		t.Fatal("expected only a head read on the second request")
	}
	d.headErr = outage
	if g, err := s.Grants(ctx, "north", "ann"); err != outage || g.Can("read") {
		t.Fatal(g, err)
	}
	d.headErr = nil
	d.rev = 0
	if g, err := s.Grants(ctx, "north", "ann"); err != ErrInvalid || g.Can("read") {
		t.Fatal("trusted a regressed revision", err)
	}
	d.rev = 1
	if err := source.Scope("north").As("editor").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, nil)
}

// TestLocalBound evicts cold scopes and never carries assignments between generations.
func TestLocalBound(t *testing.T) {
	ctx := t.Context()
	s, err := NewCached(ctx, NewMemory(), CacheConfig{SingleWriter: true, Store: localFixture()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Scope("north").As("a").CreateRole(ctx, "reader", "read"); err != nil {
		t.Fatal(err)
	}
	if err := s.Scope("north").As("a").Assign(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, []authz.Role{"reader"}, "read")
	first := s.local.find("north")
	if s.local.install("north") != first {
		t.Fatal("duplicated a concurrent scope")
	}
	if err := first.load(ctx, s, "north", 1); err != nil {
		t.Fatal(err)
	}
	if roles, err := first.fill(ctx, s, "north", memberKey{first.current.Load(), "ann"}); err != nil || len(roles) != 1 {
		t.Fatal(roles, err)
	}
	if _, err := first.fill(ctx, s, "north", memberKey{new(localRevision), "ann"}); err != errChanged {
		t.Fatal(err)
	}
	for i := range maxLocalScopes {
		s.local.acquire(fmt.Sprint(i))
	}
	if len(s.local.scopes) != maxLocalScopes || s.local.find("north") != nil {
		t.Fatal("scope limit")
	}
	requireMember(t, s, "ann", 2, []authz.Role{"reader"}, "read")
	if first.current.Load().namespace == s.local.find("north").current.Load().namespace {
		t.Fatal("assignment namespace reused")
	}
	if roles, err := s.assignments(ctx, "north", 1, "ann"); err != nil || len(roles) != 0 {
		t.Fatal(roles, err)
	}
	s.local.publish(ctx, "north", View{revision: 1}, nil, true)
	requireMember(t, s, "ann", 2, []authz.Role{"reader"}, "read")
	s.local.publish(ctx, "north", View{revision: 4}, nil, true)
	if s.local.find("north").current.Load() != nil {
		t.Fatal("missed a revision gap")
	}
	requireMember(t, s, "ann", 2, []authz.Role{"reader"}, "read")
}

// TestLocalDelayedAssignment pauses an old fill across revocation and cancels a separate waiter.
func TestLocalDelayedAssignment(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	s, err := NewCached(ctx, source, CacheConfig{SingleWriter: true, Store: localFixture()})
	if err != nil {
		t.Fatal(err)
	}
	d.delayed = make(chan struct{})
	d.resume = make(chan struct{})
	read := func(ctx context.Context) chan error {
		result := make(chan error, 1)
		go func() {
			m, err := s.Lookup(ctx, "north", "ann")
			if err == nil && (m.Revision != 2 || m.Grants.Can("read")) {
				err = errors.New("served an old assignment")
			}
			result <- err
		}()
		return result
	}
	first := read(ctx)
	<-d.delayed
	waitctx, cancel := context.WithCancel(ctx)
	waiter := &waiting{Context: waitctx, joined: make(chan struct{})}
	canceled := read(waiter)
	<-waiter.joined
	cancel()
	if err := <-canceled; err != context.Canceled {
		t.Fatal(err)
	}
	if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, nil)
	close(d.resume)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, nil)
	if d.points.Load() != 2 {
		t.Fatal("unexpected number of membership reads", d.points.Load())
	}
}

type boundedCache struct {
	*testCache
	failDelete bool
}

// Delete confirms eviction completes before admitting an additional cache entry.
func (c *boundedCache) Delete(_ context.Context, key string) error {
	if c.failDelete {
		return outage
	}
	delete(c.data, key)
	return nil
}

// TestLocalCapacity checks an explicit small cache, including failed admission and wraparound.
func TestLocalCapacity(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	cache := &boundedCache{testCache: localFixture()}
	s, err := NewCached(ctx, source, CacheConfig{SingleWriter: true, Store: cache, MaxUsers: 2})
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	requireMember(t, s, "bob", 1, nil)
	cache.failDelete = true
	if _, err := s.Lookup(ctx, "north", "eve"); err != outage {
		t.Fatal(err)
	}
	cache.failDelete = false
	requireMember(t, s, "eve", 1, nil)
	requireMember(t, s, "bob", 1, nil)
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	if len(cache.data) != 2 || d.points.Load() != 5 {
		t.Fatal(len(cache.data), d.points.Load())
	}
}

// TestConditionalEditor keeps single-account batches narrow and protects delegation against stale validation.
func TestConditionalEditor(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	s, err := NewCached(ctx, source, CacheConfig{SingleWriter: true, Store: localFixture()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Scope("north").As("admin").Apply(ctx, 1); err != ErrInvalid {
		t.Fatal(err)
	}
	actor, err := s.Lookup(ctx, "north", "ann")
	if err != nil {
		t.Fatal(err)
	}
	permissions, parents, ok := actor.Direct("reader")
	if !ok || len(parents) != 0 || !slices.Equal(permissions, []authz.Permission{"read"}) {
		t.Fatal(permissions, parents)
	}
	permissions[0] = "write"
	direct, _, _ := actor.Direct("reader")
	if direct[0] != "read" {
		t.Fatal("borrowed a cached definition")
	}
	editor := s.Scope("north").As("admin")
	if err := editor.Apply(ctx, 1<<63-1, Grant("reader", "write")); err != ErrInvalid {
		t.Fatal(err)
	}
	if err := editor.Apply(ctx, 1, Assign("  ", "reader")); err != ErrInvalid {
		t.Fatal(err)
	}
	if err := editor.Apply(ctx, actor.Revision, Create("staff", "edit"), Remove("ann", "reader"), Assign("ann", "staff")); err != nil {
		t.Fatal(err)
	}
	if err := editor.Apply(ctx, actor.Revision, Grant("staff", "delete")); err != authz.ErrConflict {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, []authz.Role{"staff"}, "edit")
	if d.bulk.Load() != 0 {
		t.Fatal("loaded unrelated memberships")
	}
	if err := editor.Apply(ctx, 2, Assign("ann", "reader"), Assign("bob", "reader")); err != nil {
		t.Fatal(err)
	}
	if d.bulk.Load() != 0 {
		t.Fatal("two accounts loaded unrelated memberships")
	}
	requireMember(t, s, "bob", 3, []authz.Role{"reader"}, "read")
	if err := editor.Apply(ctx, 3, Remove("ann", "reader"), Delete("reader")); err != ErrInUse {
		t.Fatal(err)
	}
	if err := s.Scope("").As("admin").Apply(ctx, 0, Create("staff")); err != ErrInvalid {
		t.Fatal(err)
	}
}

// TestLocalExternalWrite keeps overlapping transactions checked and retires a failed writer's view.
func TestLocalExternalWrite(t *testing.T) {
	ctx := t.Context()
	source, d := observedStore(t)
	s, err := NewCached(ctx, source, CacheConfig{SingleWriter: true, Store: localFixture()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Scope("north").ExternalWrite(nil); err != ErrInvalid {
		t.Fatal(err)
	}
	if err := source.Scope("north").ExternalWrite(func() error { return outage }); err != outage {
		t.Fatal(err)
	}
	requireMember(t, s, "north-reader", 1, nil)
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	scope := s.Scope("north")
	if err := scope.ExternalWrite(func() error {
		if err := scope.ExternalWrite(func() error {
			return source.Scope("north").As("peer").Remove(ctx, "ann", "reader")
		}); err != nil {
			return err
		}
		requireMember(t, s, "ann", 2, nil)
		return outage
	}); err != outage {
		t.Fatal(err)
	}
	if d.heads.Load() != 2 {
		t.Fatal("lost the outer barrier", d.heads.Load())
	}
	requireMember(t, s, "ann", 2, nil)
	if d.heads.Load() != 2 {
		t.Fatal("kept checking the primary after the writer finished")
	}
	if err := s.Scope("other").ExternalWrite(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

type delayedScope struct {
	*observedDriver
	started, resume chan struct{}
	first           atomic.Bool
}

// Load pauses the initial read after it has captured its revision, leaving writes free to commit.
func (d *delayedScope) Load(ctx context.Context, scope string, revision uint64, m driver.Membership) (uint64, driver.Record, error) {
	n, rec, err := d.observedDriver.Load(ctx, scope, revision, m)
	if d.first.CompareAndSwap(false, true) {
		close(d.started)
		<-d.resume
	}
	return n, rec, err
}

// TestColdScopeRevocation checks that a canceled waiter can leave while a bulk read is blocked,
// and that a revocation invalidates a cold load even before the first graph is resident.
func TestColdScopeRevocation(t *testing.T) {
	ctx := t.Context()
	_, driver := observedStore(t)
	d := &delayedScope{observedDriver: driver, started: make(chan struct{}), resume: make(chan struct{})}
	s, err := NewCached(ctx, NewStore(d), CacheConfig{Load: PerScope, SingleWriter: true})
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context) chan error {
		result := make(chan error, 1)
		go func() {
			member, err := s.Lookup(ctx, "north", "ann")
			if err == nil && (member.Revision != 2 || member.Grants.Can("read")) {
				err = errors.New("granted a revoked permission")
			}
			result <- err
		}()
		return result
	}
	first := read(ctx)
	<-d.started
	waitctx, cancel := context.WithCancel(ctx)
	waiter := &waiting{Context: waitctx, joined: make(chan struct{})}
	canceled := read(waiter)
	<-waiter.joined
	cancel()
	if err := <-canceled; err != context.Canceled {
		t.Fatal(err)
	}
	if err := s.Scope("north").As("admin").Revoke(ctx, "reader", "read"); err != nil {
		t.Fatal(err)
	}
	close(d.resume)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, []authz.Role{"reader"})
	if d.bulk.Load() != 2 {
		t.Fatal("extra bulk reads", d.bulk.Load())
	}
}

// TestRestoredMembership simulates a driver returning an earlier value after eviction or recovery.
func TestRestoredMembership(t *testing.T) {
	for _, evicted := range []bool{false, true} {
		ctx := t.Context()
		source, d := observedStore(t)
		cache := localFixture()
		s, err := NewCached(ctx, source, CacheConfig{Store: cache})
		if err != nil {
			t.Fatal(err)
		}
		requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
		stale := maps.Clone(cache.data)
		if evicted {
			clear(cache.data)
		}
		if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != nil {
			t.Fatal(err)
		}
		cache.data = stale
		requireMember(t, s, "ann", 2, nil)
		if d.points.Load() != 2 {
			t.Fatal("did not reload the restored assignment")
		}
	}
}

type failingRead struct {
	*testCache
	err error
}

// Get simulates an outage while a valid assignment still resides in the cache.
func (c *failingRead) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c.err != nil {
		return nil, false, c.err
	}
	return c.testCache.Get(ctx, key)
}

// TestLocalDriverFailure denies malformed entries and propagates cache read failures.
func TestLocalDriverFailure(t *testing.T) {
	ctx := t.Context()
	source, _ := observedStore(t)
	cache := &failingRead{testCache: localFixture()}
	s, err := NewCached(ctx, source, CacheConfig{Store: cache})
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	cache.err = outage
	if g, err := s.Grants(ctx, "north", "ann"); err != outage || g.Can("read") {
		t.Fatal(g, err)
	}
	cache.err = nil
	for key := range cache.data {
		cache.data[key] = []byte("short")
	}
	if g, err := s.Grants(ctx, "north", "ann"); err != ErrInvalid || g.Can("read") {
		t.Fatal(g, err)
	}
	if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, nil)
}

// TestExplicitMiss retires a prior acknowledgement when the driver reports an expired key by error.
func TestExplicitMiss(t *testing.T) {
	ctx := t.Context()
	source, _ := observedStore(t)
	cache := &failingRead{testCache: localFixture()}
	s, err := NewCached(ctx, source, CacheConfig{Store: cache, SingleWriter: true})
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	cache.err = authzcache.ErrMiss
	if err := s.Scope("north").As("admin").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	cache.err = nil
	requireMember(t, s, "ann", 2, nil)
}

type interruptedCache struct {
	*testCache
	interrupt bool
}

// Get simulates a driver panic so a recovered request can try a fresh lookup.
func (c *interruptedCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c.interrupt {
		panic(outage)
	}
	return c.testCache.Get(ctx, key)
}

// TestLocalInterruptedRead checks that a recovered driver panic cannot keep a scope locked or revive a removed role.
func TestLocalInterruptedRead(t *testing.T) {
	ctx := t.Context()
	source, _ := observedStore(t)
	cache := &interruptedCache{testCache: localFixture()}
	s, err := NewCached(ctx, source, CacheConfig{Store: cache, SingleWriter: true})
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	for _, request := range []func(){
		func() { _, _ = s.Lookup(ctx, "north", "ann") },
		func() { _ = s.Scope("north").As("admin").Remove(ctx, "ann", "reader") },
	} {
		cache.interrupt = true
		func() {
			defer func() {
				if recover() != outage {
					t.Fatal("missing driver panic")
				}
			}()
			request()
		}()
		entry := s.local.find("north")
		if !entry.mu.TryLock() {
			t.Fatal("scope stayed locked after panic")
		}
		entry.mu.Unlock()
		cache.interrupt = false
	}
	requireMember(t, s, "ann", 2, nil)
}
