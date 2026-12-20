package authz

import (
	"slices"
	"testing"
)

// TestGrants verifies stable output, duplicate grants and a detached editor copy.
func TestGrants(t *testing.T) {
	input := []Permission{"write", "read", "read"}
	external, err := NewGrants(input...)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = "admin"
	a, err := New(Catalog{[]Permission{"write", "read", "admin"}, map[Role][]Permission{"r": {"read"}, "w": {"write", "read"}, "empty": nil}})
	if err != nil {
		t.Fatal(err)
	}
	snap := a.Snapshot()
	for _, g := range []Grants{external, snap.Grants("r", "w", "w", "unknown")} {
		keys := g.Permissions()
		if !slices.Equal(keys, []Permission{"read", "write"}) {
			t.Fatal(keys)
		}
		keys[0] = "admin"
		if g.Require("read") != nil || g.Require("admin") != ErrDenied {
			t.Fatal("input alias")
		}
	}
	if snap.Grants().Allows("read") || snap.Grants("unknown").Allows("read") {
		t.Fatal("empty grants")
	}
	for _, bad := range [][]Permission{{" read"}, make([]Permission, maxKeys+1)} {
		if _, err := NewGrants(bad...); err == nil {
			t.Fatal("invalid grant")
		}
	}
	edit := snap.Catalog()
	if _, ok := edit.Roles["empty"]; !ok {
		t.Fatal("lost empty role")
	}
	edit.Roles["w"][1] = "admin"
	delete(edit.Roles, "r")
	slices.Reverse(edit.Permissions)
	if err := a.Replace(snap.Revision(), edit); err != nil {
		t.Fatal(err)
	}
	if !a.Snapshot().Grants("w").Allows("admin") || snap.Grants("w").Allows("admin") || !snap.Grants("r").Allows("read") || snap.Catalog().Permissions[0] != "write" {
		t.Fatal("old snapshot changed")
	}
}

// TestGrantWords compares catalog export and membership across bitset boundaries.
func TestGrantWords(t *testing.T) {
	c, _, roles := fixture(4096, 32)
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	s := a.Snapshot()
	g := s.Grants(roles[0], roles[31])
	for _, p := range c.Permissions {
		if g.Allows(p) != s.Allows([]Role{roles[0], roles[31]}, p) {
			t.Fatal(p)
		}
	}
	if testing.AllocsPerRun(100, func() {
		if !g.Allows("device:0") {
			panic("missing")
		}
	}) != 0 {
		t.Fatal("allocation")
	}
}

// TestPinnedGrants keeps older masks paired with their original key order when an editor replaces a graph.
func TestPinnedGrants(t *testing.T) {
	a := MustNew(Role("member").Can("view"), Role("admin").Can("change"))
	previous := a.Grants("member")
	if err := a.ReplaceRoles(1, Role("member").Can("change"), Role("admin").Can("view")); err != nil {
		t.Fatal(err)
	}
	current := a.Grants("member")
	if !previous.Can("view") || previous.Can("change") || current.Can("view") || !current.Can("change") {
		t.Fatal("reused positions from another revision")
	}
	keys := previous.Permissions()
	keys[0] = "change"
	if !slices.Equal(previous.Permissions(), []Permission{"view"}) {
		t.Fatal("mutated an exported grant")
	}
	for _, g := range []Grants{a.Grants("unknown"), a.Grants("unknown", "missing"), MustNew(Role("empty").Can()).Grants("empty")} {
		if g.Can("view") || g.Can("change") || len(g.Permissions()) != 0 {
			t.Fatal("unknown role inherited catalog keys")
		}
	}
	s := a.Snapshot()
	if allocs := testing.AllocsPerRun(100, func() {
		if !s.Grants("member").Can("change") {
			panic("missing grant")
		}
	}); allocs != 0 {
		t.Fatal("single-role check allocated", allocs)
	}
}
