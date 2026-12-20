package driver

import (
	"testing"

	"github.com/goforj/authz"
)

// TestDiff keeps unchanged rows open and rewrites positions when precedence changes.
func TestDiff(t *testing.T) {
	before := Record{Roles: map[authz.Role]Role{"reader": {Grants: []authz.Permission{"read"}}, "editor": {Parents: []authz.Role{"reader"}}}, Members: map[string][]authz.Role{"alice": {"reader", "editor"}}}
	after := before
	after.Members = map[string][]authz.Role{"alice": {"editor"}}
	closed, opened := Diff(before, after)
	if len(closed) != 2 || len(opened) != 1 || closed[Fact{Assignment, "alice", "editor"}] != 1 {
		t.Fatal(closed, opened)
	}
	if pos, ok := opened[Fact{Assignment, "alice", "editor"}]; !ok || pos != 0 {
		t.Fatal(opened)
	}
}
