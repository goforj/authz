package driver

import (
	"reflect"
	"slices"
	"strconv"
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

// TestMembershipBatches distinguishes graph-only reads from complete scopes
// and verifies that each explicitly requested key appears in one query.
func TestMembershipBatches(t *testing.T) {
	ids := make([]string, 1001)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	selection := Membership{All: true, Filter: ids}
	calls := 0
	selection.Batches(func([]string) bool {
		calls++
		return false
	})
	if calls != 1 {
		t.Fatalf("iterator continued after the first failed batch, got %d calls", calls)
	}
	for _, tc := range []struct {
		name string
		m    Membership
		want [][]string
	}{
		{"graph", Membership{}, nil},
		{"point", Membership{Subject: "user"}, [][]string{{"user"}}},
		{"all", Membership{All: true}, [][]string{nil}},
		{"filtered", selection, [][]string{ids[:500], ids[500:1000], ids[1000:]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Collect(tc.m.Batches)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %d batches, expected %d with the exact requested keys", len(got), len(tc.want))
			}
		})
	}
}
