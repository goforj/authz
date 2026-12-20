package main

import (
	"context"
	"database/sql"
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

	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"goforj.dev/cache"
	"goforj.dev/orm"
)

type queryMeter struct{ atomic.Int64 }

// TraceQueryStart counts actual PostgreSQL calls from both adapters.
func (m *queryMeter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	m.Add(1)
	return ctx
}

// TraceQueryEnd completes the pgx query tracer contract.
func (*queryMeter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type cacheMeter struct {
	authzcache.Store
	hits, puts atomic.Int64
}

// Get counts cache hits including the second check during a concurrent fill.
func (c *cacheMeter) Get(ctx context.Context, k string) ([]byte, bool, error) {
	v, ok, err := c.Store.Get(ctx, k)
	if ok {
		c.hits.Add(1)
	}
	return v, ok, err
}

// Set counts the number of published grant entries.
func (c *cacheMeter) Set(ctx context.Context, k string, v []byte, ttl time.Duration) error {
	c.puts.Add(1)
	return c.Store.Set(ctx, k, v, ttl)
}

// TestScale runs only against a disposable PostgreSQL schema requested by the operator.
func TestScale(t *testing.T) {
	if os.Getenv("AUTHZ_SCALE") != "1" || os.Getenv("AUTHZ_POSTGRES_DSN") == "" {
		t.Skip("set AUTHZ_SCALE=1 and AUTHZ_POSTGRES_DSN")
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
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(32)
	native, err := ormrbac.Open(db, orm.Config{Dialect: orm.Postgres}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := rbac.NewSQL(db, rbac.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []struct{ users, tenants int }{{1000, 1}, {100000, 1}, {1000000, 1}, {1000000, 1000}} {
		t.Run(fmt.Sprintf("%d-users-%d-tenants", size.users, size.tenants), func(t *testing.T) {
			seedScale(t, db, size.users, size.tenants)
			native, err := ormrbac.Open(db, orm.Config{Dialect: orm.Postgres}, "authz_")
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name   string
				roles  *rbac.Store
				cached bool
			}{
				{"sql", raw, false}, {"orm", native, false}, {"sql-cache", raw, true}, {"orm-cache", native, true},
			} {
				t.Run(tc.name, func(t *testing.T) { measureScale(t, meter, tc.roles, size.users, size.tenants, tc.cached, false) })
			}
			t.Run("orm-mixed", func(t *testing.T) { measureScale(t, meter, native, size.users, size.tenants, true, true) })
		})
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

// measureScale mixes a hot working set with uniform cold requests and an independent revocation writer.
func measureScale(t *testing.T, meter *queryMeter, roles *rbac.Store, users, tenants int, cached, mixed bool) {
	const concurrency = 32
	const operations = 4096
	ctx := t.Context()
	cm := &cacheMeter{Store: cache.NewMemoryStore(ctx)}
	if cached {
		var err error
		roles, err = roles.WithCache(cm, "scale", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
	}
	rng := rand.New(rand.NewPCG(17, 91))
	ids := make([]int, operations)
	for i := range ids {
		if i%5 == 0 {
			ids[i] = rng.IntN(users)
		} else {
			ids[i] = rng.IntN(64)
		}
	}
	times := make([]time.Duration, operations)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	meter.Store(0)
	var workers sync.WaitGroup
	var completed, writes atomic.Int64
	var longest time.Duration
	start := time.Now()
	if mixed {
		workers.Go(func() {
			edit := roles.Scope("0").As("benchmark")
			for i := 0; i < 8; i++ {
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
				g, err := roles.Grants(ctx, strconv.Itoa(id%tenants), strconv.Itoa(id))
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
	runtime.ReadMemStats(&after)
	if completed.Load() != operations {
		t.Fatal("incomplete workload")
	}
	if !mixed && tenants == 1 && strings.HasSuffix(t.Name(), "/orm") && meter.Load() > 2*operations+5 {
		t.Fatal("reloaded a warm role graph")
	}
	if !mixed && cached && tenants == 1 && meter.Load() > operations*23/10 {
		t.Fatal("excessive warm database traffic")
	}
	slices.Sort(times)
	t.Logf("ops/s=%.0f p50=%s p95=%s p99=%s allocs/op=%d bytes/op=%d heap_delta=%d queries/op=%.3f hits=%d fills=%d max_post_revoke_check=%s", operations/elapsed.Seconds(), times[operations/2], times[operations*95/100], times[operations*99/100], (after.Mallocs-before.Mallocs)/operations, (after.TotalAlloc-before.TotalAlloc)/operations, int64(after.HeapAlloc)-int64(before.HeapAlloc), float64(meter.Load())/operations, cm.hits.Load(), cm.puts.Load(), longest)
	if !mixed && meter.Load() > 6*operations {
		t.Fatal("exceeded six statements per cold lookup")
	}
	if cached && !mixed && cm.hits.Load() < operations*7/10 {
		t.Fatal("hot working set missed its 70 percent hit budget")
	}
}
