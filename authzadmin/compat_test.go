package authzadmin_test

import (
	"context"
	"testing"

	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/rbac"
)

// TestCompatibility exercises both import paths against one store and history.
func TestCompatibility(t *testing.T) {
	var roles *rbac.Store = authzadmin.NewMemory()
	var batch = []rbac.Change{
		authzadmin.Create("reader", "read"), authzadmin.Create("owner"),
		authzadmin.Inherit("owner", "reader"), authzadmin.Assign("alice", "owner"),
		authzadmin.Grant("owner", "write"), authzadmin.Revoke("owner", "write"),
		authzadmin.Remove("alice", "owner"), authzadmin.Detach("owner", "reader"),
		authzadmin.Delete("reader"), rbac.Grant("owner", "own"), rbac.Assign("alice", "owner"),
	}
	view, err := roles.Apply(context.Background(), "north", "admin", 0, batch...)
	if err != nil || !view.Allows("alice", "own") {
		t.Fatal(err)
	}
	if _, err := authzadmin.NewSQL(nil, authzadmin.SQLite); err != nil {
		t.Fatal(err)
	}
	if _, err := authzadmin.NewSQLWithPrefix(nil, authzadmin.SQLite, "!"); err != rbac.ErrInvalid {
		t.Fatal(err)
	}
}
