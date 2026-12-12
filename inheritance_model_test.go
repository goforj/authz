package authz_test

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/goforj/authz"
)

// grantDistances records the shortest grant path length for each role and key.
// An absent entry means the role has no path to a grant.
type grantDistances map[authz.Role]map[authz.Permission]int

// modelGraph builds parents before children so a plain map can compute expected
// results without using the library's graph traversal or permission masks.
func modelGraph(rng *rand.Rand, keys []authz.Permission) ([]authz.Role, []authz.Definition, grantDistances) {
	roles := make([]authz.Role, 24)
	var defs []authz.Definition
	dist := grantDistances{}
	for i := range roles {
		role := authz.Role(fmt.Sprint("role", i))
		roles[i] = role
		dist[role] = map[authz.Permission]int{}
		var direct []authz.Permission
		for range rng.IntN(18) {
			key := keys[rng.IntN(len(keys))]
			dist[role][key] = 1
			direct = append(direct, key)
		}
		var parents []authz.Role
		if i > 0 {
			for range rng.IntN(6) {
				parent := roles[rng.IntN(i)]
				parents = append(parents, parent)
				for key, n := range dist[parent] {
					if old := dist[role][key]; old == 0 || n+1 < old {
						dist[role][key] = n + 1
					}
				}
			}
		}
		defs = append(defs, role.Can(direct...).Inherits(parents...))
	}
	rng.Shuffle(len(defs), func(i, j int) { defs[i], defs[j] = defs[j], defs[i] })
	return roles, defs, dist
}

// TestInheritanceModel compares three public decision paths with a reproducible
// set of graphs containing duplicate parents, unknown roles and sparse grants.
func TestInheritanceModel(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 523))
	keys := make([]authz.Permission, 139)
	for i := range keys {
		keys[i] = authz.Permission(fmt.Sprint("key", i))
	}
	for trial := range 500 {
		roles, defs, dist := modelGraph(rng, keys)
		access := authz.MustNew(defs...)
		for range 4 {
			selected := []authz.Role{"unknown"}
			for range rng.IntN(6) {
				selected = append(selected, roles[rng.IntN(len(roles))])
			}
			grants := access.Grants(selected...)
			for _, key := range keys {
				shortest := 0
				for _, role := range selected {
					if n := dist[role][key]; n != 0 && (shortest == 0 || n < shortest) {
						shortest = n
					}
				}
				decision := access.Explain(selected, key)
				want := shortest != 0
				if decision.Allowed != want || len(decision.Path) != shortest || grants.Can(key) != want || access.Allows(selected, key) != want {
					t.Fatalf("graph %d, roles %v, key %s: expected path length %d, got %+v", trial, selected, key, shortest, decision)
				}
			}
		}
	}
}
