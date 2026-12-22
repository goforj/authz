package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
)

// compareHistory replays a fixed mix of grants, assignments and inheritance
// changes. A separate pool reads each revision after all later edits commit.
func compareHistory(t *testing.T, writer, reader *rbac.Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scope := fmt.Sprintf("history-%d", time.Now().UnixNano())
	reference := rbac.NewMemory()
	roles := []authz.Role{"viewer", "editor", "owner"}
	keys := []authz.Permission{"read", "write", "remove"}
	members := []string{"alice", "Alice", "bob", "zoë", "zoe\u0308", "李", "🙂", "u:8"}
	rng := rand.New(rand.NewPCG(111, 235))
	edits := []rbac.Change{
		rbac.Create("viewer", "read"), rbac.Create("editor", "write"),
		rbac.Create("owner"), rbac.Inherit("owner", "editor", "viewer"),
		rbac.Assign("alice", "owner"),
	}
	const revisions = 128
	for i := range revisions {
		if i > 0 {
			edits = edits[:0]
			for range 3 {
				u := members[rng.IntN(len(members))]
				key := keys[rng.IntN(len(keys))]
				role := roles[rng.IntN(len(roles))]
				choices := []rbac.Change{
					rbac.Assign(u, role), rbac.Remove(u, role),
					rbac.Grant(role, key), rbac.Revoke(role, key),
					rbac.Inherit("editor", "viewer"), rbac.Detach("editor", "viewer"),
				}
				edits = append(edits, choices[rng.IntN(len(choices))])
			}
		}
		actor := members[i%len(members)]
		for _, store := range []*rbac.Store{reference, writer} {
			if _, err := store.Apply(ctx, scope, actor, uint64(i), edits...); err != nil {
				t.Fatalf("writing revision %d: %v", i+1, err)
			}
		}
	}
	for i := range revisions {
		n := uint64(i + 1)
		want, err := reference.At(ctx, scope, n)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.At(ctx, scope, n)
		if err != nil {
			t.Fatalf("reading revision %d: %v", n, err)
		}
		if want.Actor() != got.Actor() || !slices.Equal(want.Subjects(), got.Subjects()) || !slices.Equal(want.Permissions(), got.Permissions()) {
			t.Fatalf("revision %d: different audit actor or inventory", n)
		}
		for _, role := range roles {
			a, b, ok := want.Direct(role)
			c, d, exists := got.Direct(role)
			if !ok || !exists || !slices.Equal(a, c) || !slices.Equal(b, d) {
				t.Fatalf("revision %d: different definition for %s", n, role)
			}
		}
		for _, subject := range members {
			if !slices.Equal(want.Roles(subject), got.Roles(subject)) {
				t.Fatalf("revision %d: different assignments for %s", n, subject)
			}
			for _, key := range keys {
				a, b := want.Explain(subject, key), got.Explain(subject, key)
				if a.Allowed != b.Allowed || a.Reason != b.Reason || !slices.Equal(a.Path, b.Path) || got.Allows(subject, key) != b.Allowed {
					t.Fatalf("revision %d, member %s, permission %s: want %v, got %v", n, subject, key, a, b)
				}
			}
		}
	}
}
