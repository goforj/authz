package ormrbac_test

import (
	"context"
	"database/sql"
	"errors"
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
