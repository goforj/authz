package authzadmin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/goforj/authz"
)

// TestQueries distinguishes role membership from grants across scopes and revisions.
func TestQueries(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	empty, err := store.Read(ctx, "north")
	if err != nil || empty.Scope() != "north" || len(empty.Subjects())+len(empty.RoleNames())+len(empty.Permissions()) != 0 {
		t.Fatal("empty scope", err)
	}
	v, err := store.Apply(ctx, "north", "setup", 0, Create("viewer", "read"), Create("editor", "write"), Inherit("editor", "viewer"), Create("guest"), Assign("zoe", "editor", "viewer"), Assign("alice", "editor"), Assign("pat", "guest"))
	if err != nil || v.Scope() != "north" {
		t.Fatal(err)
	}
	if !slices.Equal(v.RoleNames(), []authz.Role{"editor", "guest", "viewer"}) || !slices.Equal(v.Permissions(), []authz.Permission{"read", "write"}) {
		t.Fatal("inventory")
	}
	if !slices.Equal(v.Subjects(), []string{"alice", "pat", "zoe"}) {
		t.Fatal(v.Subjects())
	}
	roles, err := v.RolesWithPermission("read")
	if err != nil || !slices.Equal(roles, []authz.Role{"editor", "viewer"}) {
		t.Fatal(roles, err)
	}
	direct, err := v.SubjectsWithRole("viewer")
	if err != nil || !slices.Equal(direct, []string{"zoe"}) {
		t.Fatal(direct, err)
	}
	readers, err := v.SubjectsWithPermission("read")
	if err != nil || !slices.Equal(readers, []string{"alice", "zoe"}) {
		t.Fatal(readers, err)
	}
	readers[0] = "bad"
	if _, err = v.SubjectsWithRole("Viewer"); !errors.Is(err, authz.ErrUnknownRole) {
		t.Fatal(err)
	}
	if _, err = v.SubjectsWithPermission("Read"); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatal(err)
	}
	south, err := store.Apply(ctx, "south", "setup", 0, Create("viewer", "read"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := south.SubjectsWithPermission("read"); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	if err := store.Scope("north").As("pat").Remove(ctx, "alice", "editor"); err != nil {
		t.Fatal(err)
	}
	old, err := store.At(ctx, "north", 1)
	if err != nil || old.Scope() != "north" {
		t.Fatal(err)
	}
	for _, view := range []View{v, old} {
		if got, err := view.SubjectsWithPermission("read"); err != nil || !slices.Equal(got, []string{"alice", "zoe"}) {
			t.Fatal(got, err)
		}
	}
	latest, err := store.Read(ctx, "north")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := latest.SubjectsWithPermission("read"); err != nil || !slices.Equal(got, []string{"zoe"}) {
		t.Fatal(got, err)
	}
}

// BenchmarkSubjectsWithPermission isolates a pinned report from loading or compiling the scope.
func BenchmarkSubjectsWithPermission(b *testing.B) {
	for _, size := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			changes := []Change{Create("viewer", "read"), Create("editor", "write"), Inherit("editor", "viewer")}
			for i := range size {
				role := authz.Role("viewer")
				if i%10 == 0 {
					role = "editor"
				}
				changes = append(changes, Assign(fmt.Sprint(i), role))
			}
			v, err := NewMemory().Apply(context.Background(), "north", "setup", 0, changes...)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				got, err := v.SubjectsWithPermission("write")
				if err != nil || len(got) != size/10 {
					b.Fatal(len(got), err)
				}
			}
		})
	}
}
