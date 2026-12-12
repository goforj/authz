package authz

import (
	"errors"
	"slices"
	"testing"
)

// TestInventory keeps a declared but unused key distinct from a misspelled reference.
func TestInventory(t *testing.T) {
	a, err := New(Catalog{Permissions: []Permission{"write", "read", "unused"}, Roles: map[Role][]Permission{"empty": nil, "writer": {"write"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Snapshot()
	if got := s.RoleNames(); !slices.Equal(got, []Role{"empty", "writer"}) {
		t.Fatal(got)
	}
	keys := s.Permissions()
	if !slices.Equal(keys, []Permission{"read", "unused", "write"}) {
		t.Fatal(keys)
	}
	keys[0] = "bad"
	if s.Catalog().Permissions[0] != "write" || s.Permissions()[0] != "read" {
		t.Fatal("changed source order")
	}
	if roles, err := s.RolesWithPermission("unused"); err != nil || len(roles) != 0 {
		t.Fatal(roles, err)
	}
	if _, err := s.RolesWithPermission("typo"); !errors.Is(err, ErrUnknownPermission) {
		t.Fatal(err)
	}
	const base Role = "base"
	const child Role = "child"
	inherited := MustNew(base.Can("read"), child.Inherits(base)).Snapshot()
	if roles, err := inherited.RolesWithPermission("read"); err != nil || !slices.Equal(roles, []Role{base, child}) {
		t.Fatal(roles, err)
	}
}
