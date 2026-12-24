package authzadmin_test

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/rbac"
)

// TestPublishedAPI checks that both import paths operate on one store and share errors.
func TestPublishedAPI(t *testing.T) {
	ctx := t.Context()
	var store *rbac.Store = authzadmin.NewMemory()
	changes := []authzadmin.Change{
		authzadmin.Create("reader", "read"),
		authzadmin.Create("editor"),
		authzadmin.Inherit("editor", "reader"),
		authzadmin.Assign("alice", "editor"),
	}
	var view authzadmin.View
	view, err := store.Apply(ctx, "north", "operator", 0, changes...)
	if err != nil || !view.Allows("alice", "read") {
		t.Fatal(view, err)
	}
	editor := store.Scope("north").As("operator")
	if err := editor.DeleteRole(ctx, "reader"); !errors.Is(err, authzadmin.ErrInUse) {
		t.Fatal(err)
	}
	if err := editor.Revoke(ctx, "reader", "read"); err != nil {
		t.Fatal(err)
	}
	grants, err := store.Grants(ctx, "north", "alice")
	if err != nil || grants.Can("read") {
		t.Fatal(grants, err)
	}
	if err := editor.Apply(ctx, 2,
		authzadmin.Grant("reader", "write"),
		authzadmin.Revoke("reader", "write"),
		authzadmin.Detach("editor", "reader"),
		authzadmin.Remove("alice", "editor"),
		authzadmin.Delete("reader"),
	); err != nil {
		t.Fatal(err)
	}
}

// TestPublishedConstructors checks the dialect and prefix accepted by the old entry points.
func TestPublishedConstructors(t *testing.T) {
	// Constructors validate configuration before any query reaches the pool.
	pool := new(sql.DB)
	for _, dialect := range []authzadmin.Dialect{authzadmin.SQLite, authzadmin.MySQL, authzadmin.Postgres} {
		if _, err := authzadmin.NewSQL(pool, dialect); err != nil {
			t.Fatal(err)
		}
		if _, err := authzadmin.NewSQLWithPrefix(pool, dialect, "team_"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := authzadmin.NewSQLWithPrefix(pool, authzadmin.SQLite, "invalid-prefix"); !errors.Is(err, authzadmin.ErrInvalid) {
		t.Fatal(err)
	}
}
