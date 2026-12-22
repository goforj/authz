package rbac

import (
	"context"
	"slices"
	"testing"

	"github.com/goforj/authz"
)

// TestMemberSnapshot checks that both read APIs share one graph and neither
// lends writable assignments or role definitions to an application.
func TestMemberSnapshot(t *testing.T) {
	ctx := t.Context()
	s, d := observedStore(t)
	before, err := s.Lookup(ctx, "north", "ann")
	if err != nil || before.Revision != 1 || !slices.Equal(before.Roles, []authz.Role{"reader"}) {
		t.Fatal(before, err)
	}
	before.Roles[0] = "other"
	keys, _, ok := before.Direct("reader")
	if !ok || !slices.Equal(keys, []authz.Permission{"read"}) {
		t.Fatal(keys)
	}
	keys[0] = "write"
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	if d.loads.Load() != 1 || d.heads.Load() != 3 || d.points.Load() != 3 {
		t.Fatal("expected one graph and three fresh point reads", d.loads.Load(), d.heads.Load(), d.points.Load())
	}
	d.pointErr = outage
	if got, err := s.Lookup(ctx, "north", "ann"); err != outage || got.Revision != 0 || got.Grants.Can("read") {
		t.Fatal("failed membership read returned access", got, err)
	}
	d.pointErr = nil
	if err := s.Scope("north").As("admin").Revoke(ctx, "reader", "read"); err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 2, []authz.Role{"reader"})
	old, _, _ := before.Direct("reader")
	if !slices.Equal(old, []authz.Permission{"read"}) || !before.Grants.Can("read") {
		t.Fatal("editing a role changed an earlier member")
	}
}

// TestMemoryMemberHistory verifies the current, historical and in-flight
// publication cases without allowing a caller to mutate committed assignments.
func TestMemoryMemberHistory(t *testing.T) {
	s := NewMemory()
	ctx := t.Context()
	old, err := s.Apply(ctx, "north", "owner", 0, Create("reader", "read"), Assign("ann", "reader"))
	if err != nil {
		t.Fatal(err)
	}
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	requireMember(t, s, "ann", 1, []authz.Role{"reader"}, "read")
	if err := s.Scope("north").As("owner").Remove(ctx, "ann", "reader"); err != nil {
		t.Fatal(err)
	}
	m := s.backend.(*memory)
	m.remember(old)
	if got := m.current("north", 0); got == nil || got.Revision() != 2 {
		t.Fatal("late publication replaced current membership")
	}
	historical, err := s.resolve(ctx, "north", "ann", 1)
	if err != nil || historical.Revision != 1 || !historical.Grants.Can("read") {
		t.Fatal("wrong pinned revision", historical, err)
	}
	requireMember(t, s, "ann", 2, nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if m, err := s.Lookup(canceled, "north", "ann"); err != context.Canceled || m.Revision != 0 {
		t.Fatal(m, err)
	}
}
