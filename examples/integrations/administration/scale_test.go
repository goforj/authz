package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"goforj.dev/cache"
	"goforj.dev/orm"
)

type readerKey struct{}
type membershipKey struct{}

type queryMeter struct {
	atomic.Int64
	db          *sql.DB
	memberships atomic.Int64
	rows        atomic.Int64
}

// reset separates measurement phases after all earlier workers have returned.
func (m *queryMeter) reset() {
	m.Store(0)
	m.memberships.Store(0)
	m.rows.Store(0)
}

// TraceQueryStart counts actual PostgreSQL calls from both adapters.
func (m *queryMeter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	m.Add(1)
	if ctx.Value(readerKey{}) != nil && strings.Contains(data.SQL, "authz_subject_roles") && strings.HasPrefix(data.SQL, "SELECT ") {
		m.memberships.Add(1)
		return context.WithValue(ctx, membershipKey{}, true)
	}
	return ctx
}

// TraceQueryEnd counts returned assignments so one full scan cannot pass a point-read budget.
func (m *queryMeter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(membershipKey{}) != nil {
		m.rows.Add(data.CommandTag.RowsAffected())
	}
}

type cacheMeter struct {
	authzcache.Store
	puts, evictions atomic.Int64
}

// Set counts the number of published grant entries.
func (c *cacheMeter) Set(ctx context.Context, k string, v []byte, ttl time.Duration) error {
	c.puts.Add(1)
	return c.Store.Set(ctx, k, v, ttl)
}

// Delete verifies eviction against the actual GoForj store during the full-population sweep.
func (c *cacheMeter) Delete(ctx context.Context, key string) error {
	if _, present, err := c.Store.Get(ctx, key); err != nil || !present {
		return fmt.Errorf("evicting an absent assignment: %v", err)
	}
	if err := c.Store.Delete(ctx, key); err != nil {
		return err
	}
	if _, present, err := c.Store.Get(ctx, key); err != nil || present {
		return fmt.Errorf("assignment survived eviction: %v", err)
	}
	c.evictions.Add(1)
	return nil
}

// TestScale runs only against a disposable PostgreSQL schema requested by the operator.
func TestScale(t *testing.T) {
	mode := os.Getenv("AUTHZ_SCALE")
	if (mode != "1" && mode != "long") || os.Getenv("AUTHZ_POSTGRES_DSN") == "" {
		t.Skip("set AUTHZ_SCALE=1 and AUTHZ_POSTGRES_DSN")
	}
	load := scaleLoad{operations: 4096, concurrency: 32, edits: 8}
	if mode == "long" {
		load = scaleLoad{operations: 65536, concurrency: 128, edits: 128}
	}
	cfg, err := pgx.ParseConfig(os.Getenv("AUTHZ_POSTGRES_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	meter := new(queryMeter)
	cfg.Tracer = meter
	schema := "scale_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	meter.db = db
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(32)
	native, err := ormrbac.Open(db, orm.Config{Dialect: orm.Postgres}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, size := range []struct{ users, tenants int }{{1000, 1}, {100000, 1}, {1000000, 1}, {1000000, 1000}} {
		t.Run(fmt.Sprintf("%d-users-%d-tenants", size.users, size.tenants), func(t *testing.T) {
			seedScale(t, db, size.users, size.tenants)
			// Truncation reuses revision numbers. Each restored dataset needs a
			// fresh store so a prior run cannot supply a graph for the same key.
			raw, err := rbac.NewSQL(db, rbac.Postgres)
			if err != nil {
				t.Fatal(err)
			}
			native, err := ormrbac.Open(db, orm.Config{Dialect: orm.Postgres}, "authz_")
			if err != nil {
				t.Fatal(err)
			}
			t.Run("static", func(t *testing.T) {
				measureScale(t, meter, workload{name: "static", static: staticReaders(t, size.users, size.tenants)}, size.users, size.tenants, load)
			})
			t.Run("memory", func(t *testing.T) {
				measureMemory(t, meter, size.users, size.tenants, load)
			})
			cases := []workload{
				{name: "sql", roles: raw},
				{name: "orm", roles: native},
				{name: "sql-cache", roles: raw, cached: true},
				{name: "sql-local-checked", roles: raw, local: true, checked: true},
				{name: "orm-cache", roles: native, cached: true},
				{name: "orm-local", roles: native, local: true},
				{name: "orm-local-checked", roles: native, local: true, checked: true},
			}
			if size.users == 1000000 {
				cases = append(cases, workload{name: "orm-hot", roles: native, cached: true, hot: true},
					workload{name: "orm-cold", roles: native, cached: true, cold: true},
					workload{name: "orm-local-hot", roles: native, local: true, hot: true},
					workload{name: "sql-local-checked-hot", roles: raw, local: true, checked: true, hot: true},
					workload{name: "orm-local-checked-hot", roles: native, local: true, checked: true, hot: true},
					workload{name: "orm-local-cold", roles: native, local: true, cold: true})
			}
			cases = append(cases, workload{name: "orm-mixed", roles: native, cached: true, mixed: true},
				workload{name: "orm-local-mixed", roles: native, local: true, mixed: true},
				workload{name: "sql-local-peer-mixed", roles: raw, local: true, checked: true, mixed: true},
				workload{name: "orm-local-peer-mixed", roles: native, local: true, checked: true, mixed: true})
			if mode == "long" && size.users == 1000000 {
				cases = append(cases, workload{name: "orm-local-sweep", roles: native, local: true, cold: true, sweep: true})
			}
			for _, mode := range []rbac.LoadMode{rbac.PerUser, rbac.PerScope, rbac.OnStartup} {
				t.Run([]string{"per-user", "per-scope", "on-startup"}[mode], func(t *testing.T) {
					measureResidency(t, native, meter, size.users, size.tenants, mode)
				})
			}
			expectedHistory := size.tenants
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if tc.mixed {
						expectedHistory += 2 * load.edits
					}
					measureScale(t, meter, tc, size.users, size.tenants, load)
				})
			}
			t.Run("batch-edit", func(t *testing.T) {
				checkBatchReads(t, meter, raw, native, size.tenants)
				expectedHistory += 2
			})
			var active, history int
			if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM authz_subject_roles WHERE end_revision IS NULL").Scan(&active); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM authz_audit_log").Scan(&history); err != nil {
				t.Fatal(err)
			}
			if active != size.users || history != expectedHistory {
				t.Fatalf("unexpected persisted edits: %d active assignments, %d audit records", active, history)
			}
		})
	}
}

// checkBatchReads changes two users in the same workspace, then restores
// them through the other adapter. Count rows separately from write statements.
func checkBatchReads(t *testing.T, meter *queryMeter, raw, native *rbac.Store, tenants int) {
	t.Helper()
	ctx := t.Context()
	traced := context.WithValue(ctx, readerKey{}, true)
	second := strconv.Itoa(tenants)
	for _, tc := range []struct {
		name           string
		writer, reader *rbac.Store
		restore        bool
	}{
		{"sql", raw, native, false},
		{"orm", native, raw, true},
	} {
		member, err := tc.writer.Lookup(ctx, "0", "0")
		if err != nil {
			t.Fatal(err)
		}
		changes := []rbac.Change{rbac.Create("editor", "edit")}
		var from, to authz.Role = "reader", "editor"
		if tc.restore {
			changes = nil
			from, to = to, from
		}
		for _, id := range []string{"0", second} {
			changes = append(changes, rbac.Remove(id, from), rbac.Assign(id, to))
		}
		meter.reset()
		if err := tc.writer.Scope("0").As("owner").Apply(traced, member.Revision, changes...); err != nil {
			t.Fatal(err)
		}
		t.Logf("adapter=%s assignment_queries=%d assignment_rows=%d", tc.name, meter.memberships.Load(), meter.rows.Load())
		if meter.memberships.Load() != 1 || meter.rows.Load() != 2 {
			t.Fatal("expected one assignment query returning two rows")
		}
		for _, id := range []string{"0", second, strconv.Itoa(2 * tenants)} {
			m, err := tc.reader.Lookup(ctx, "0", id)
			wantRead := tc.restore || id != "0" && id != second
			if err != nil || m.Revision != member.Revision+1 || m.Grants.Can("read") != wantRead || m.Grants.Can("edit") == wantRead {
				t.Fatalf("wrong grants for %s after %s edit: %v", id, tc.name, err)
			}
		}
	}
}

// seedScale uses set operations to avoid measuring a million fixture writes as application traffic.
func seedScale(t *testing.T, db *sql.DB, users, tenants int) {
	t.Helper()
	for _, q := range []string{
		"TRUNCATE authz_revisions,authz_audit_log,authz_roles,authz_permissions,authz_role_permissions,authz_subject_roles,authz_role_inheritance",
		fmt.Sprintf("INSERT INTO authz_revisions SELECT i::text,1,'v2' FROM generate_series(0,%d) i", tenants-1),
		"INSERT INTO authz_audit_log SELECT scope_key,1,'seed',0 FROM authz_revisions",
		"INSERT INTO authz_roles(scope_key,role_key,revision) SELECT scope_key,'reader',1 FROM authz_revisions",
		"INSERT INTO authz_permissions(scope_key,permission_key,revision) SELECT scope_key,'read',1 FROM authz_revisions",
		"INSERT INTO authz_role_permissions(scope_key,role_key,permission_key,position_index,revision) SELECT scope_key,'reader','read',0,1 FROM authz_revisions",
		fmt.Sprintf("INSERT INTO authz_subject_roles(scope_key,subject_key,role_key,position_index,revision) SELECT (i%%%d)::text,i::text,'reader',0,1 FROM generate_series(0,%d) i", tenants, users-1),
		"ANALYZE authz_subject_roles",
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
}

// staticReaders uses the same tenant membership as the database cases. The
// application owns the directory and a single immutable reader catalog.
func staticReaders(t *testing.T, users, tenants int) func(context.Context, string, string) (authz.Grants, error) {
	t.Helper()
	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{"read"},
		Roles:       map[authz.Role][]authz.Permission{"reader": {"read"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scopes := make(map[string]string, users)
	for id := range users {
		scopes[strconv.Itoa(id)] = strconv.Itoa(id % tenants)
	}
	return func(ctx context.Context, scope, subject string) (authz.Grants, error) {
		if err := ctx.Err(); err != nil {
			return authz.Grants{}, err
		}
		if scopes[subject] != scope {
			return authz.Grants{}, nil
		}
		return access.Grants("reader"), nil
	}
}

// measureMemory seeds one revision per tenant. A million assignments in one
// scope exceed the memory backend's 4 MiB encoded snapshot limit.
func measureMemory(t *testing.T, meter *queryMeter, users, tenants int, load scaleLoad) {
	t.Helper()
	store := rbac.NewMemory()
	for tenant := range tenants {
		changes := make([]rbac.Change, 0, users/tenants+1)
		changes = append(changes, rbac.Create("reader", "read"))
		for id := tenant; id < users; id += tenants {
			changes = append(changes, rbac.Assign(strconv.Itoa(id), "reader"))
		}
		scope := strconv.Itoa(tenant)
		_, err := store.Apply(t.Context(), scope, "seed", 0, changes...)
		if users == 1000000 && tenants == 1 {
			if !errors.Is(err, rbac.ErrInvalid) {
				t.Fatalf("expected oversized memory snapshot to fail, got %v", err)
			}
			view, err := store.Read(t.Context(), scope)
			if err != nil || view.Revision() != 0 || len(view.Subjects()) != 0 || len(view.RoleNames()) != 0 {
				t.Fatalf("oversized snapshot changed the store: revision %d, err %v", view.Revision(), err)
			}
			t.Log("memory snapshot exceeds 4 MiB, no revision committed")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	measureScale(t, meter, workload{name: "memory", roles: store, memory: true}, users, tenants, load)
	t.Run("cached", func(t *testing.T) {
		measureScale(t, meter, workload{name: "memory-cache", roles: store, memory: true, local: true, checked: true}, users, tenants, load)
	})
}

type scaleLoad struct {
	operations, concurrency, edits int
}

type workload struct {
	name                     string
	roles                    *rbac.Store
	static                   func(context.Context, string, string) (authz.Grants, error)
	memory                   bool
	cached, mixed, hot, cold bool
	local, checked, sweep    bool
}

// measureScale separates a skewed directory from repeated hot keys and entirely new keys.
func measureScale(t *testing.T, meter *queryMeter, tc workload, users, tenants int, load scaleLoad) {
	concurrency, operations := load.concurrency, load.operations
	if tc.sweep {
		operations = users
	}
	roles, cached, mixed := tc.roles, tc.cached || tc.local, tc.mixed
	ctx := t.Context()
	reader := context.WithValue(ctx, readerKey{}, true)
	cm := &cacheMeter{Store: cache.NewMemoryStore(ctx)}
	if cached {
		var err error
		if tc.local {
			roles, err = rbac.NewCached(ctx, roles, rbac.CacheConfig{Store: cm, SingleWriter: !tc.checked})
		} else {
			roles, err = roles.WithCache(cm, "scale", time.Minute)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	grants := tc.static
	if grants == nil {
		grants = roles.Grants
	}
	rng := rand.New(rand.NewPCG(17, 91))
	ids := make([]int, operations)
	for i := range ids {
		if tc.cold {
			ids[i] = i
		} else if !tc.hot && i%5 == 0 {
			ids[i] = rng.IntN(users)
		} else {
			ids[i] = rng.IntN(64)
		}
	}
	if tc.hot {
		for id := range 64 {
			g, err := roles.Grants(ctx, strconv.Itoa(id%tenants), strconv.Itoa(id))
			if err != nil || !g.Can("read") {
				t.Fatal("warm read", err)
			}
		}
		cm.puts.Store(0)
	}
	times := make([]time.Duration, operations)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	meter.reset()
	poolBefore := meter.db.Stats()
	var workers sync.WaitGroup
	var completed, writes atomic.Int64
	var longest time.Duration
	start := time.Now()
	if mixed {
		workers.Go(func() {
			writer := roles
			if tc.checked {
				writer = tc.roles
			}
			edit := writer.Scope("0").As("benchmark")
			for range load.edits {
				if err := edit.Assign(ctx, "temporary", "reader"); err != nil {
					t.Error(err)
					return
				}
				if g, err := roles.Grants(ctx, "0", "temporary"); err != nil || !g.Can("read") {
					t.Error("missing grant", err)
					return
				}
				if err := edit.Remove(ctx, "temporary", "reader"); err != nil {
					t.Error(err)
					return
				}
				then := time.Now()
				if g, err := roles.Grants(ctx, "0", "temporary"); err != nil || g.Can("read") {
					t.Error("stale grant", err)
					return
				}
				longest = max(longest, time.Since(then))
			}
		})
	}
	for w := range concurrency {
		workers.Go(func() {
			for i := w; i < operations; i += concurrency {
				id := ids[i]
				then := time.Now()
				g, err := grants(reader, strconv.Itoa(id%tenants), strconv.Itoa(id))
				times[i] = time.Since(then)
				if g.Require("write") == nil {
					writes.Add(1)
				}
				if err != nil || !g.Can("read") || writes.Load() != 0 {
					t.Error("unexpected decision", err)
					return
				}
				completed.Add(1)
			}
		})
	}
	workers.Wait()
	elapsed := time.Since(start)
	poolAfter := meter.db.Stats()
	runtime.ReadMemStats(&after)
	var retained runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&retained)
	runtime.KeepAlive(roles)
	runtime.KeepAlive(ids)
	reads := int64(operations)
	if completed.Load() != reads {
		t.Fatal("incomplete workload")
	}
	membershipReads := meter.memberships.Load()
	// A populated slot may hold a different key. Only count reads that avoided membership SQL.
	effectiveHits := reads - membershipReads
	if tc.static != nil || tc.memory {
		if meter.Load() != 0 {
			t.Fatal("in-process reader issued SQL")
		}
		effectiveHits = 0
		if cached {
			effectiveHits = reads - cm.puts.Load()
		}
	} else if membershipReads > reads || (!cached && effectiveHits != 0) || (cached && !mixed && cm.puts.Load() != membershipReads) {
		t.Fatalf("inconsistent database or cache counters: %d reads, %d membership queries, %d fills", reads, membershipReads, cm.puts.Load())
	}
	if tc.sweep {
		retainedKeys := cm.puts.Load() - cm.evictions.Load()
		if retainedKeys != 65536 || cm.puts.Load() != reads {
			t.Fatalf("unexpected cache population after %d requests: %d", reads, retainedKeys)
		}
		t.Logf("distinct_users=%d evictions=%d retained_keys=%d", reads, cm.evictions.Load(), retainedKeys)
	}
	slices.Sort(times)
	t.Logf("pool_limit=%d pool_waits=%d pool_wait_time=%s", poolAfter.MaxOpenConnections,
		poolAfter.WaitCount-poolBefore.WaitCount, poolAfter.WaitDuration-poolBefore.WaitDuration)
	t.Logf("requests=%d workers=%d ops/s=%.0f p50=%s p95=%s p99=%s allocs/op=%d bytes/op=%d heap_delta=%d retained_delta=%d queries/op=%.3f effective_hits=%d hit_rate=%.2f%% fills=%d max_post_revoke_check=%s",
		reads, concurrency, float64(reads)/elapsed.Seconds(),
		times[operations/2], times[operations*95/100], times[operations*99/100],
		(after.Mallocs-before.Mallocs)/uint64(reads), (after.TotalAlloc-before.TotalAlloc)/uint64(reads),
		int64(after.HeapAlloc)-int64(before.HeapAlloc), int64(retained.HeapAlloc)-int64(before.HeapAlloc),
		float64(meter.Load())/float64(reads), effectiveHits, 100*float64(effectiveHits)/float64(reads), cm.puts.Load(), longest)
	switch {
	case tc.static != nil || tc.memory:
		if cached && effectiveHits < reads*7/10 {
			t.Fatal("skewed workload missed the 70 percent hit budget")
		}
	case !mixed && meter.rows.Load() != membershipReads:
		t.Fatalf("%d targeted queries returned %d membership rows", membershipReads, meter.rows.Load())
	case tc.checked && tc.hot && (meter.Load() < 1 || meter.Load() > reads || membershipReads != 0):
		t.Fatalf("expected only fresh revision checks, got %d queries and %d assignment reads", meter.Load(), membershipReads)
	case tc.local && tc.hot && !tc.checked && meter.Load() != 0:
		t.Fatalf("warm local lookup issued %d SQL statements", meter.Load())
	case tc.local && !tc.checked && !mixed && meter.Load() > membershipReads+int64(5*tenants):
		t.Fatal("reloaded a role graph or queried a revision on a warm request")
	case tc.cold && effectiveHits != 0:
		t.Fatal("unique cold subjects unexpectedly avoided membership queries")
	case tc.hot && effectiveHits < reads*99/100:
		t.Fatal("prewarmed subjects missed the 99 percent hit budget")
	case cached && !mixed && !tc.cold && effectiveHits < reads*7/10:
		t.Fatal("skewed workload missed the 70 percent hit budget")
	case !mixed && tenants == 1 && (tc.name == "orm" || tc.name == "sql") && meter.Load() > 2*reads+5:
		t.Fatal("reloaded a warm role graph")
	case !mixed && cached && tenants == 1 && meter.Load() > reads*23/10:
		t.Fatal("excessive warm database traffic")
	case !mixed && meter.Load() > 6*reads:
		t.Fatal("exceeded six statements per cold lookup")
	}
}

// measureResidency isolates first-use work from retained memory and repeated authorizations.
func measureResidency(t *testing.T, source *rbac.Store, meter *queryMeter, users, tenants int, mode rbac.LoadMode) {
	ctx := context.WithValue(t.Context(), readerKey{}, true)
	cfg := rbac.CacheConfig{Load: mode, SingleWriter: true}
	cm := &cacheMeter{Store: cache.NewMemoryStore(ctx)}
	if mode == rbac.PerUser {
		cfg.Store = cm
	}
	if mode == rbac.OnStartup {
		cfg.Scopes = []string{"0"}
	}
	var before, after runtime.MemStats
	// A second collection drops idle buffers and finalized caches from earlier cases.
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&before)
	meter.reset()
	start := time.Now()
	s, err := rbac.NewCached(ctx, source, cfg)
	if err != nil {
		t.Fatal(err)
	}
	startup := time.Since(start)
	initial := meter.Load()
	if (mode == rbac.OnStartup) != (initial != 0) {
		t.Fatalf("unexpected startup SQL: %d", initial)
	}
	const active = 64
	read := func() {
		for i := range active {
			m, err := s.Lookup(ctx, "0", strconv.Itoa(i*tenants))
			if err != nil || len(m.Roles) != 1 || !m.Grants.Can("read") || m.Grants.Can("write") {
				t.Fatal("unexpected membership", err)
			}
		}
	}
	start = time.Now()
	read()
	first := time.Since(start)
	fills := meter.memberships.Load()
	want := int64(1)
	if mode == rbac.PerUser {
		want = active
	}
	wantRows := int64(users / tenants)
	if mode == rbac.PerUser {
		wantRows = active
	}
	if fills != want || meter.rows.Load() != wantRows {
		t.Fatalf("got %d membership queries for %d rows, want %d for %d", fills, meter.rows.Load(), want, wantRows)
	}
	if mode == rbac.OnStartup && meter.Load() != initial {
		t.Fatal("queried a preloaded scope")
	}
	total := meter.Load()
	for range 10 {
		read()
	}
	if meter.Load() != total {
		t.Fatalf("warm requests performed %d database operations", meter.Load()-total)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(s)
	runtime.KeepAlive(cm)
	t.Logf("stored=%d scope_members=%d active=%d startup=%s startup_queries=%d first_pass=%s first_pass_queries=%d membership_reads=%d membership_rows=%d cache_fills=%d warm_queries=0 retained_delta=%d",
		users, users/tenants, active, startup, initial, first, total-initial, fills, meter.rows.Load(), cm.puts.Load(), int64(after.HeapAlloc)-int64(before.HeapAlloc))
}
