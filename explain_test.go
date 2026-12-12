package authz

import (
	"slices"
	"testing"
)

// TestExplain verifies shortest paths and snapshot isolation across a revoke.
func TestExplain(t *testing.T) {
	a := MustNew(Role("base").Can("read"), Role("editor").Can("write").Inherits("base"), Role("lead").Inherits("editor", "other"), Role("other").Inherits("base"))
	old := a.Snapshot()
	for _, tc := range []struct {
		roles  []Role
		p      Permission
		path   []Role
		reason string
	}{
		{nil, "read", nil, "no assigned roles"},
		{[]Role{"lead"}, "other", nil, "unknown permission"},
		{[]Role{"unknown", "base"}, "write", nil, "no matching grant"},
		{[]Role{"lead", "lead"}, "read", []Role{"lead", "editor", "base"}, "inherited grant"},
		{[]Role{"lead", "base"}, "read", []Role{"base"}, "direct grant"},
		{[]Role{"lead", "other"}, "read", []Role{"other", "base"}, "inherited grant"},
		{[]Role{"editor"}, "write", []Role{"editor"}, "direct grant"},
	} {
		d := a.Explain(tc.roles, tc.p)
		if d.Allowed != a.Allows(tc.roles, tc.p) || d.Revision != 1 || d.Reason != tc.reason || !slices.Equal(d.Path, tc.path) {
			t.Fatal(d, tc)
		}
		if d.Allowed {
			d.Path[0] = "mutated"
		}
	}
	if err := a.ReplaceRoles(1, Role("lead").Can()); err != nil {
		t.Fatal(err)
	}
	if a.Explain([]Role{"lead"}, "read").Allowed || !old.Explain([]Role{"lead"}, "read").Allowed {
		t.Fatal("stale path")
	}
}
