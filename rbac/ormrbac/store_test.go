package ormrbac_test

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/orm"
)

// TestTransaction proves an outer rollback discards every role, assignment and audit entry.
func TestTransaction(t *testing.T) {
	ctx := t.Context()
	pool, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	cfg := orm.Config{Dialect: orm.SQLite}
	roles, err := ormrbac.Open(pool, cfg, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := roles.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	db := orm.Open(pool, cfg)
	rollback := errors.New("rollback")
	for _, outcome := range []error{rollback, nil} {
		err = db.Transaction(ctx, func(tx orm.DB) error {
			scoped := ormrbac.New(tx)
			if err := scoped.Migrate(ctx); err == nil {
				t.Fatal("expected explicit migrations")
			}
			if _, err := scoped.WithCache(nil, "tx", time.Minute); err != rbac.ErrInvalid {
				t.Fatal(err)
			}
			if _, err := scoped.Apply(ctx, "a", "system", 0, rbac.Create("reader", "read"), rbac.Assign("alice", "reader")); err != nil {
				return err
			}
			if g, err := scoped.Grants(ctx, "a", "alice"); err != nil || !g.Can("read") {
				t.Fatal(err)
			}
			return outcome
		})
		if err != outcome {
			t.Fatal(err)
		}
		v, err := roles.Read(ctx, "a")
		if err != nil || v.Allows("alice", "read") != (outcome == nil) {
			t.Fatal(v.Revision(), err)
		}
	}
	if _, err := roles.At(ctx, "a", 2); err != rbac.ErrNotFound {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := roles.Grants(canceled, "a", "alice"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestPrefix proves isolation on a shared pool and primary routing on borrowed sessions.
func TestPrefix(t *testing.T) {
	ctx := t.Context()
	pool, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cfg := orm.Config{Dialect: orm.SQLite}
	if _, err := ormrbac.Open(pool, cfg, "invalid-"); err == nil {
		t.Fatal("accepted invalid prefix")
	}
	for _, prefix := range []string{"authz_", "second_"} {
		s, err := ormrbac.Open(pool, cfg, prefix)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Apply(ctx, "a", "system", 0, rbac.Create("reader", "read"), rbac.Assign(prefix, "reader")); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Resolve = func(_ context.Context, r orm.Route) (*sql.DB, error) {
		if !r.Write {
			t.Fatal("replica read")
		}
		return pool, nil
	}
	if _, err := ormrbac.Open(pool, cfg, "authz_"); err == nil {
		t.Fatal("ambiguous migration target")
	}
	s := ormrbac.New(orm.Open(nil, cfg))
	if g, err := s.Grants(ctx, "a", "authz_"); err != nil || !g.Can("read") {
		t.Fatal(err)
	}
	if g, err := s.Grants(ctx, "a", "second_"); err != nil || g.Can("read") {
		t.Fatal(err)
	}
}

// TestRequestVisibility keeps cached graph and membership reads from skipping per-request ORM checks.
func TestRequestVisibility(t *testing.T) {
	ctx := t.Context()
	pool, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	base, err := ormrbac.Open(pool, orm.Config{Dialect: orm.SQLite}, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Apply(ctx, "north", "owner", 0, rbac.Create("reader", "read"), rbac.Assign("alice", "reader")); err != nil {
		t.Fatal(err)
	}

	type restricted struct{}
	limited := context.WithValue(ctx, restricted{}, true)
	reject := errors.New("blocked by application")
	hook := func(ctx context.Context, _ orm.DB, e orm.Event) error {
		if e.Table == "authz_role_permissions" && ctx.Value(restricted{}) == true {
			return reject
		}
		return nil
	}
	policy := func(ctx context.Context, r orm.Route) ([]orm.Constraint, error) {
		if r.Table == "authz_role_permissions" && ctx.Value(restricted{}) == true {
			return []orm.Constraint{{Column: "permission_key", Value: "hidden"}}, nil
		}
		return nil, nil
	}
	for _, tc := range []struct {
		name string
		cfg  orm.Config
		want error
	}{
		{"policy", orm.Config{Dialect: orm.SQLite, Policy: policy}, nil},
		{"before", orm.Config{Dialect: orm.SQLite, Hooks: orm.Hooks{Before: hook}}, reject},
		{"after", orm.Config{Dialect: orm.SQLite, Hooks: orm.Hooks{After: hook}}, reject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := ormrbac.Open(pool, tc.cfg, "authz_")
			if err != nil {
				t.Fatal(err)
			}
			if g, err := store.Grants(ctx, "north", "alice"); err != nil || !g.Can("read") {
				t.Fatal("warm", err)
			}
			if g, err := store.Grants(limited, "north", "alice"); !errors.Is(err, tc.want) || g.Can("read") {
				t.Error("reused a graph across request policies", err)
			}
			if m, err := store.Lookup(limited, "north", "alice"); !errors.Is(err, tc.want) || m.Grants.Can("read") {
				t.Error("member lookup bypassed the request policy", err)
			}
			if _, err := store.WithCache(nil, "test", time.Minute); err != rbac.ErrInvalid {
				t.Error("accepted shared grants", err)
			}
		})
	}
}

// TestBulkAssignments keeps batch provisioning from running one ORM operation per subject.
func TestBulkAssignments(t *testing.T) {
	ctx := t.Context()
	pool, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	var writes int
	cfg := orm.Config{Dialect: orm.SQLite, Hooks: orm.Hooks{Observe: func(e orm.Event, _ time.Duration, err error) {
		if e.Table == "authz_subject_roles" && e.Operation == "create" && err == nil {
			writes++
		}
	}}}
	store, err := ormrbac.Open(pool, cfg, "authz_")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	changes := []rbac.Change{rbac.Create("reader", "read")}
	for i := range 300 {
		changes = append(changes, rbac.Assign(strconv.Itoa(i), "reader"))
	}
	if _, err := store.Apply(ctx, "north", "owner", 0, changes...); err != nil {
		t.Fatal(err)
	}
	view, err := store.Read(ctx, "north")
	if err != nil || len(view.Subjects()) != 300 || !view.Allows("299", "read") {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("got %d ORM create operations for one assignment batch", writes)
	}
}
