package ormrbac

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/internal/driver"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/orm"
)

// roleDatabase gives each failure case an independent primary and a real migration.
func roleDatabase(t *testing.T) (*sql.DB, *rbac.Store) {
	t.Helper()
	pool, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	pool.SetMaxOpenConns(1)
	store, err := Open(pool, orm.Config{Dialect: orm.SQLite}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pool, store
}

// seedInheritance exercises all relationship types in one revision.
func seedInheritance(t *testing.T, store *rbac.Store) error {
	t.Helper()
	_, err := store.Apply(t.Context(), "north", "owner", 0,
		rbac.Create("reader", "read"), rbac.Create("writer"),
		rbac.Inherit("writer", "reader"), rbac.Assign("alice", "writer"))
	return err
}

// TestRelationshipHistory checks every interval after deleting a previously inherited role.
func TestRelationshipHistory(t *testing.T) {
	ctx := t.Context()
	pool, store := roleDatabase(t)
	if err := seedInheritance(t, store); err != nil {
		t.Fatal(err)
	}
	if g, err := store.Grants(ctx, "north", "alice"); err != nil || !g.Can("read") {
		t.Fatal("initial inheritance", err)
	}
	b := backend{db: orm.Open(pool, orm.Config{Dialect: orm.SQLite})}
	if err := b.Append(ctx, "north", 1, driver.Record{}, driver.Record{}); err != authz.ErrConflict {
		t.Fatal("lost revision race", err)
	}
	if _, err := store.Apply(ctx, "north", "editor", 1,
		rbac.Remove("alice", "writer"), rbac.Detach("writer", "reader"), rbac.Delete("reader")); err != nil {
		t.Fatal(err)
	}
	if g, err := store.Grants(ctx, "north", "alice"); err != nil || g.Can("read") {
		t.Fatal("revoked permissions remained visible", err)
	}
	historical, err := store.At(ctx, "north", 1)
	if err != nil || !historical.Allows("alice", "read") {
		t.Fatal("deletion changed an earlier revision", err)
	}
	for _, table := range []string{"roles", "permissions", "role_permissions", "role_inheritance", "subject_roles"} {
		var closed int
		if err := pool.QueryRow("SELECT count(*) FROM authz_" + table + " WHERE end_revision=2").Scan(&closed); err != nil || closed != 1 {
			t.Errorf("%s: %d closed rows, %v", table, closed, err)
		}
	}
}

// TestIncompleteHistory ensures unavailable relations cannot silently remove restrictions.
func TestIncompleteHistory(t *testing.T) {
	for _, table := range []string{"audit_log", "roles", "role_permissions", "role_inheritance", "subject_roles"} {
		t.Run(table, func(t *testing.T) {
			pool, store := roleDatabase(t)
			if err := seedInheritance(t, store); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec("DROP TABLE authz_" + table); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Read(t.Context(), "north"); err == nil {
				t.Error("returned an incomplete administrative view")
			}
			if g, err := store.Grants(t.Context(), "north", "alice"); err == nil || g.Can("read") {
				t.Error("returned grants from incomplete history", err)
			}
		})
	}
}

// TestMalformedHistory rejects corrupt claims and orphaned grants or inheritance.
func TestMalformedHistory(t *testing.T) {
	for name, statement := range map[string]string{
		"revision": "UPDATE authz_revisions SET revision=0",
		"grant":    "UPDATE authz_role_permissions SET role_key='missing'",
		"parent":   "UPDATE authz_role_inheritance SET role_key='missing'",
	} {
		t.Run(name, func(t *testing.T) {
			pool, store := roleDatabase(t)
			if err := seedInheritance(t, store); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(statement); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Read(t.Context(), "north"); !errors.Is(err, rbac.ErrInvalid) {
				t.Fatal("accepted malformed history", err)
			}
		})
	}
}

// TestRejectedWrite checks that a failed insert leaves no claim, audit entry or new relationship.
func TestRejectedWrite(t *testing.T) {
	tables := []string{"revisions", "audit_log", "roles", "permissions", "role_permissions", "role_inheritance", "subject_roles"}
	for _, table := range tables {
		t.Run(table, func(t *testing.T) {
			pool, store := roleDatabase(t)
			if _, err := pool.Exec("CREATE TRIGGER reject_insert BEFORE INSERT ON authz_" + table + " BEGIN SELECT RAISE(ABORT, 'write rejected'); END"); err != nil {
				t.Fatal(err)
			}
			if err := seedInheritance(t, store); err == nil || errors.Is(err, authz.ErrConflict) {
				t.Fatal("missing storage error", err)
			}
			for _, name := range tables {
				var rows int
				if err := pool.QueryRow("SELECT count(*) FROM authz_" + name).Scan(&rows); err != nil || rows != 0 {
					t.Errorf("%s retained %d rows: %v", name, rows, err)
				}
			}
		})
	}
}

// TestRejectedRemoval keeps the last grant and audit revision intact on a failed or skipped update.
func TestRejectedRemoval(t *testing.T) {
	for _, failure := range []string{"RAISE(IGNORE)", "RAISE(ABORT, 'write rejected')"} {
		t.Run(failure, func(t *testing.T) {
			pool, store := roleDatabase(t)
			if err := seedInheritance(t, store); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec("CREATE TRIGGER reject_expiry BEFORE UPDATE ON authz_subject_roles BEGIN SELECT " + failure + "; END"); err != nil {
				t.Fatal(err)
			}
			if err := store.Scope("north").As("editor").Remove(t.Context(), "alice", "writer"); err == nil {
				t.Fatal("accepted a failed removal")
			}
			v, err := store.Read(t.Context(), "north")
			if err != nil || v.Revision() != 1 || !v.Allows("alice", "read") {
				t.Fatal("lost the prior revision", err)
			}
		})
	}
}

// TestUnknownRelationship rejects future driver facts that this adapter cannot persist.
func TestUnknownRelationship(t *testing.T) {
	pool, _ := roleDatabase(t)
	db := orm.Open(pool, orm.Config{Dialect: orm.SQLite})
	unknown := driver.Fact{Kind: driver.Kind(-1)}
	if err := expire(t.Context(), db, "north", 2, unknown); err != rbac.ErrInvalid {
		t.Fatal(err)
	}
	if err := insertFacts(t.Context(), db, "north", 2, map[driver.Fact]int{unknown: 0}); err != rbac.ErrInvalid {
		t.Fatal(err)
	}
}

// TestCanceledDuringLastRead simulates a request ending before the last ORM result reaches its caller.
func TestCanceledDuringLastRead(t *testing.T) {
	db, roles := roleDatabase(t)
	cfg := orm.Config{Dialect: orm.SQLite}
	if _, err := roles.Apply(t.Context(), "north", "owner", 0, rbac.Create("reader", "read"), rbac.Assign("a", "reader")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pool", "borrowed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg.Hooks.Observe = func(e orm.Event, _ time.Duration, err error) {
				if e.Table == "authz_subject_roles" && err == nil {
					cancel()
				}
			}
			store, err := Open(db, cfg, "authz_")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "borrowed" {
				store = New(orm.Open(db, cfg))
			}
			g, err := store.Grants(ctx, "north", "a")
			if ctx.Err() == nil {
				t.Fatal("observer did not run")
			}
			if !errors.Is(err, context.Canceled) || g.Allows("read") {
				t.Fatalf("canceled during final read: allowed=%v error=%v", g.Allows("read"), err)
			}
		})
	}
}
