package authz

import (
	"fmt"
	"slices"
	"testing"
)

// TestDefinitions checks a diamond graph declared out of order and detached inputs.
func TestDefinitions(t *testing.T) {
	keys := []Permission{"read"}
	parents := []Role{"reader"}
	reader := Role("reader").Can(keys...)
	writer := Role("writer").Can("write").Inherits(parents...)
	keys[0] = "delete"
	parents[0] = "missing"
	a := MustNew(Role("lead").Inherits("writer", "reporter"), writer, reader, Role("reporter").Can("export", "export").Inherits("reader"))
	g := a.Grants("lead")
	if !slices.Equal(g.Permissions(), []Permission{"export", "read", "write"}) {
		t.Fatal(g)
	}
	if !g.Can("read") || g.Can("delete") || g.CanAny() || g.CanAll() || !g.CanAll("write", "read", "read") || g.CanAll("write", "delete") || !g.CanAny("delete", "read") || g.CanAny("delete") {
		t.Fatal("unexpected grants")
	}
	if a.Grants("reader").CanAny("export", "write") || a.Grants("writer").Can("export") {
		t.Fatal("reverse inheritance")
	}
	if n := testing.AllocsPerRun(500, func() {
		if !g.CanAny("delete", "read") || !g.CanAll("read", "write") {
			panic("grant changed")
		}
	}); n != 0 {
		t.Fatal(n)
	}
	copy, err := New(a.Snapshot().Catalog())
	if err != nil || !copy.Grants("lead").CanAll("read", "write", "export") {
		t.Fatal(err)
	}
}

// TestInvalidDefinitions checks all graph and key validation before publication.
func TestInvalidDefinitions(t *testing.T) {
	r := Role("r")
	keys := make([]Permission, maxKeys+1)
	for i := range keys {
		keys[i] = Permission(fmt.Sprint(i))
	}
	for _, defs := range [][]Definition{
		make([]Definition, maxKeys+1), {r.Can(keys...)}, {r.Can(), r.Can()}, {r.Can("")}, {Role("").Can()},
		{r.Inherits("unknown")}, {r.Inherits(r)}, {r.Inherits("b"), Role("b").Inherits("c"), Role("c").Inherits(r)},
	} {
		if a, err := NewRoles(defs...); err == nil || a != nil {
			t.Fatal("accepted invalid definitions")
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected construction panic")
		}
	}()
	MustNew(r.Inherits("missing"))
}

// TestInheritedWords exercises parent masks spanning several machine words.
func TestInheritedWords(t *testing.T) {
	defs := make([]Definition, 130)
	for i := range defs {
		defs[i] = Role(fmt.Sprint(i)).Can(Permission(fmt.Sprint(i)))
		if i > 0 {
			defs[i] = defs[i].Inherits(Role(fmt.Sprint(i - 1)))
		}
	}
	a := MustNew(defs...)
	if len(a.Grants("129").Permissions()) != 130 || a.Grants("64").Can("65") {
		t.Fatal("incorrect transitive closure")
	}
}

// TestReplaceRoles checks revocation across generations and shared revision conflicts.
func TestReplaceRoles(t *testing.T) {
	viewer := Role("viewer")
	editor := Role("editor").Can("edit").Inherits(viewer)
	lead := Role("lead").Inherits("editor")
	a := MustNew(viewer.Can("read", "export"), editor, lead)
	before := a.Snapshot()
	if err := a.ReplaceRoles(1, viewer.Inherits("lead"), editor, lead); err == nil || a.Snapshot().Revision() != 1 {
		t.Fatal("invalid graph published")
	}
	if err := a.ReplaceRoles(1, viewer.Can("read"), editor, lead); err != nil {
		t.Fatal(err)
	}
	now := a.Grants("lead")
	if !now.CanAll("read", "edit") || now.Can("export") || !before.Grants("lead").Can("export") {
		t.Fatal("revocation")
	}
	if a.Replace(1, Catalog{}) != ErrConflict || a.ReplaceRoles(1, viewer.Can("export")) != ErrConflict {
		t.Fatal("stale edit")
	}
	if err := a.ReplaceRoles(2); err != nil || a.Grants("lead").Can("edit") {
		t.Fatal("clear", err)
	}
}
