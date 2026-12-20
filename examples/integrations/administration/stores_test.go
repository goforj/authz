package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
	"goforj.dev/orm"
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
			db, err := sql.Open(tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, adapter := range []string{"sql", "orm"} {
				t.Run("upgrade-"+adapter, func(t *testing.T) { upgrade(t, db, tc.dialect, adapter) })
				for name, mode := range map[string]rbac.LoadMode{"per-user": rbac.PerUser, "per-scope": rbac.PerScope, "startup": rbac.OnStartup} {
					t.Run(adapter+"-"+name, func(t *testing.T) { localContract(t, db, tc.dialect, adapter, mode) })
				}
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
			writer, reader := open(), open()
			contract(t, writer, reader, open)
			t.Run("history", func(t *testing.T) { compareHistory(t, writer, reader) })
			native := func() *authzadmin.Store {
				pool, err := sql.Open(tc.driver, tc.dsn)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { pool.Close() })
				store, err := ormrbac.Open(pool, orm.Config{Dialect: orm.Dialect(tc.dialect)}, "authz_")
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			t.Run("native", func(t *testing.T) { contract(t, native(), native(), native) })
			t.Run("mixed", func(t *testing.T) { contract(t, writer, native(), open) })
			t.Run("native-history", func(t *testing.T) { compareHistory(t, native(), reader) })
			t.Run("sql-history-native-reader", func(t *testing.T) { compareHistory(t, writer, native()) })
		})
	}
}

// workerCache lets one reader lose connectivity without stopping a shared Redis server.
type workerCache struct {
	authzcache.Store
	failure error
}

// Get simulates a failed read even when the backend still holds a valid entry.
func (c *workerCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c.failure != nil {
		return nil, false, c.failure
	}
	return c.Store.Get(ctx, key)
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
	link := &workerCache{Store: store}
	worker, err := b.WithCache(link, "admin-contract", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := b.CachedGrants(ctx, directory, scope, "alice")
	if err != nil || !prior.Can("read") {
		t.Fatal("cold lookup", err)
	}
	// A durable source shares grants across pools. A new memory history
	// must never inherit permissions just because it reuses revision one.
	if a != b {
		cached, err := directory.Grants(ctx, scope, "alice", 1)
		if err != nil || !cached.Can("read") {
			t.Fatal("shared SQL entry", err)
		}
	} else {
		restarted := authzadmin.NewMemory()
		if _, err := restarted.Apply(ctx, scope, "setup", 0, authzadmin.Create("viewer")); err != nil {
			t.Fatal(err)
		}
		g, err := restarted.CachedGrants(ctx, directory, scope, "alice")
		if err != nil || g.Can("read") {
			t.Fatal("reused previous memory history", err)
		}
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
	if g, err := worker.Grants(ctx, scope, "alice"); err != nil || !g.Can("read") || !g.Can("rename") {
		t.Fatal("worker missed initial grants", err)
	}
	link.failure = errors.New("worker cache offline")
	if g, err := worker.Grants(ctx, scope, "alice"); !errors.Is(err, link.failure) || g.Can("read") || g.Can("rename") {
		t.Fatal("cached access during outage", err)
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
	fresh, err := reopen().WithCache(store, "admin-contract", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.PutGrants(ctx, scope, "alice", 1, prior); err != nil {
		t.Fatal(err)
	}
	link.failure = nil
	for _, reader := range []*authzadmin.Store{worker, fresh, worker} {
		g, err := reader.Grants(ctx, scope, "alice")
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
	if !slices.Equal(old.Catalog().Permissions, old.Permissions()) {
		t.Fatal("unstable catalog order")
	}
	if old.Scope() != scope || current.Scope() != scope || other.Scope() == scope || len(other.Subjects()) != 0 {
		t.Fatal("report scope")
	}
	if !slices.Equal(old.RoleNames(), []authz.Role{"editor", "viewer"}) || !slices.Equal(old.Permissions(), []authz.Permission{"read", "rename"}) || !slices.Equal(current.Permissions(), []authz.Permission{"rename"}) {
		t.Fatal("inventory")
	}
	if direct, err := old.SubjectsWithRole("viewer"); err != nil || len(direct) != 0 {
		t.Fatal(direct, err)
	}
	if readers, err := old.SubjectsWithPermission("read"); err != nil || !slices.Equal(readers, []string{"alice"}) {
		t.Fatal(readers, err)
	}
	if _, err := current.SubjectsWithPermission("read"); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatal("revoked report", err)
	}
	if _, err := fresh.At(ctx, scope, 3); err != authzadmin.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx, scope, "pat", 2, authzadmin.Grant("viewer", "read")); err != nil {
		t.Fatal(err)
	}
	if g, err := worker.Grants(ctx, scope, "alice"); err != nil || !g.Can("read") || !g.Can("rename") {
		t.Fatal("worker missed restored grant", err)
	}
}

// openAdapter uses the same prefix and pool for the SQL and ORM contracts.
func openAdapter(db *sql.DB, dialect authzadmin.Dialect, prefix, adapter string) (*authzadmin.Store, error) {
	if adapter == "orm" {
		return ormrbac.Open(db, orm.Config{Dialect: orm.Dialect(dialect)}, prefix)
	}
	return authzadmin.NewSQLWithPrefix(db, dialect, prefix)
}

// dropTables isolates repeated integration runs on the same database.
func dropTables(t *testing.T, db *sql.DB, prefix string) {
	t.Helper()
	for _, table := range []string{"roles", "permissions", "role_permissions", "role_inheritance", "subject_roles", "audit_log", "revisions"} {
		if _, err := db.Exec("DROP TABLE " + prefix + table); err != nil {
			t.Error(err)
		}
	}
}

// upgrade simulates an interrupted import, then checks history and incremental membership changes.
func upgrade(t *testing.T, db *sql.DB, dialect authzadmin.Dialect, adapter string) {
	t.Helper()
	ctx := context.Background()
	prefix := fmt.Sprintf("legacy_%d_", time.Now().UnixNano())
	store, err := openAdapter(db, dialect, prefix, adapter)
	if err != nil {
		t.Fatal(err)
	}
	defer db.SetMaxOpenConns(db.Stats().MaxOpenConnections)
	db.SetMaxOpenConns(1)
	if err = store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	defer dropTables(t, db, prefix)
	first := `{"Version":1,"Actor":"pat","Time":123,"Roles":{"viewer":{"Grants":["read"],"Parents":null}},"Members":{"alice":["viewer"]}}`
	second := `{"Version":1,"Actor":"kim","Time":456,"Roles":{"viewer":{"Grants":["read"],"Parents":null}},"Members":{"alice":["viewer"],"bob":["viewer"]}}`
	insert := "INSERT INTO " + prefix + "revisions (scope_key,revision,payload) VALUES ('north',?,?)"
	if dialect == authzadmin.Postgres {
		insert = "INSERT INTO " + prefix + "revisions (scope_key,revision,payload) VALUES ('north',$1,$2)"
	}
	for i, data := range []string{first, "invalid"} {
		if _, err = db.Exec(insert, i+1, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err = store.Migrate(ctx); err != authzadmin.ErrInvalid {
		t.Fatal("bad snapshot", err)
	}
	if _, err = store.Read(ctx, "north"); err == nil {
		t.Fatal("served stale head")
	}
	if _, err = db.Exec("DELETE FROM " + prefix + "revisions WHERE revision=2"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(insert, 2, []byte(second)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = store.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	old, err := store.At(ctx, "north", 1)
	if err != nil || old.Actor() != "pat" || old.ChangedAt().UnixMilli() != 123 || !old.Allows("alice", "read") || old.Allows("bob", "read") {
		t.Fatal("legacy", err)
	}
	north := store.Scope("north")
	editor := north.As("alex")
	if err = editor.DeleteRole(ctx, "viewer"); err != authzadmin.ErrInUse {
		t.Fatal("assigned role deletion", err)
	}
	if err = editor.Remove(ctx, "alice", "viewer"); err != nil {
		t.Fatal(err)
	}
	g, err := store.Grants(ctx, "north", "bob")
	if err != nil || !g.Can("read") {
		t.Fatal("unrelated member", err)
	}
	if err = editor.Assign(ctx, "alice", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err = editor.Revoke(ctx, "viewer", "read"); err != nil {
		t.Fatal(err)
	}
	v, err := north.Read(ctx)
	if err != nil || v.Revision() != 5 || !slices.Equal(v.Subjects(), []string{"alice", "bob"}) || v.Allows("bob", "read") || v.Actor() != "alex" {
		t.Fatal(v, err)
	}
	for table, want := range map[string]int{"audit_log": 5, "roles": 1, "subject_roles": 3, "role_permissions": 1, "permissions": 1} {
		var count int
		if err = db.QueryRow("SELECT COUNT(*) FROM " + prefix + table).Scan(&count); err != nil || count != want {
			t.Fatal(table, count, want, err)
		}
	}
	for n := uint64(1); n <= 5; n++ {
		v, err = store.At(ctx, "north", n)
		if err != nil || v.Allows("alice", "read") != (n != 3 && n != 5) || v.Allows("bob", "read") != (n >= 2 && n < 5) {
			t.Fatal("at", n, err)
		}
	}
	// A duplicate relationship forces the insert to fail after the revision and audit writes.
	if _, err = db.Exec("INSERT INTO " + prefix + "roles (scope_key,revision,role_key) VALUES ('north',6,'duplicate')"); err != nil {
		t.Fatal(err)
	}
	if err = editor.CreateRole(ctx, "duplicate"); err == nil {
		t.Fatal("expected duplicate")
	}
	if v, err = north.Read(ctx); err != nil || v.Revision() != 5 {
		t.Fatal("partial write", err)
	}
	if _, err = store.At(ctx, "north", 6); err != authzadmin.ErrNotFound {
		t.Fatal("partial audit", err)
	}
}

// TestIgnoredWrite checks that a database silently skipping a write cannot
// publish an audit entry or make a revocation appear to have succeeded.
func TestIgnoredWrite(t *testing.T) {
	for _, adapter := range []string{"sql", "orm"} {
		t.Run(adapter, func(t *testing.T) { checkIgnoredWrites(t, adapter) })
	}
}

// checkIgnoredWrites verifies rollback at each stage of a change.
func checkIgnoredWrites(t *testing.T, adapter string) {
	for _, tc := range []struct{ table, op string }{
		{"revisions", "INSERT"}, {"audit_log", "INSERT"}, {"subject_roles", "UPDATE"}, {"role_permissions", "INSERT"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			ctx := context.Background()
			db, err := sql.Open("sqlite3", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			store, err := openAdapter(db, authzadmin.SQLite, "authz_", adapter)
			if err != nil {
				t.Fatal(err)
			}
			if err = store.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err = store.Apply(ctx, "north", "pat", 0, authzadmin.Create("viewer", "read"), authzadmin.Assign("alice", "viewer")); err != nil {
				t.Fatal(err)
			}
			q := "CREATE TRIGGER skip_write BEFORE " + tc.op + " ON authz_" + tc.table + " BEGIN SELECT RAISE(IGNORE); END"
			if _, err = db.Exec(q); err != nil {
				t.Fatal(err)
			}
			_, err = store.Apply(ctx, "north", "pat", 1, authzadmin.Remove("alice", "viewer"), authzadmin.Grant("viewer", "export"))
			if err == nil {
				t.Error("store reported success for an ignored write")
			}
			view, err := store.Read(ctx, "north")
			if err != nil || view.Revision() != 1 || !view.Allows("alice", "read") || view.Allows("alice", "export") {
				t.Fatal("unexpected state", view.Revision(), view.Roles("alice"), err)
			}
			if _, err = store.At(ctx, "north", 2); err != authzadmin.ErrNotFound {
				t.Fatal("unexpected history", err)
			}
		})
	}
}
