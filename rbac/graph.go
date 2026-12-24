package rbac

import (
	"context"
	"hash/maphash"
	"sync/atomic"

	"github.com/goforj/authz"
)

// graphs bounds retained catalogs independently of the number of tenants and subjects.
// Hash collisions evict entries. A full key comparison always precedes use.
type graphs struct {
	seed  maphash.Seed
	slots [1024]atomic.Pointer[graph]
	loads flights[graphKey, *graph]
}

// newGraphs shares compiled catalogs across SQL and ORM readers of a committed store.
func newGraphs() *graphs {
	return &graphs{seed: maphash.MakeSeed()}
}

type graphKey struct {
	scope    string
	revision uint64
}

type graph struct {
	graphKey
	snapshot    authz.Snapshot
	definitions map[authz.Role]role
}

// lookup pins a fresh revision before consulting the local catalog or membership.
func (g *graphs) lookup(ctx context.Context, s *Store, scope, subject string, n uint64) (Member, error) {
	if n == 0 {
		head, err := s.backend.head(ctx, scope)
		if err != nil || head == 0 {
			return Member{}, err
		}
		n = head
	}
	slot := &g.slots[maphash.String(g.seed, scope)%uint64(len(g.slots))]
	key := graphKey{scope, n}
	entry := slot.Load()
	if entry == nil || entry.graphKey != key {
		var err error
		entry, err = g.loads.load(ctx, key, func() (*graph, error) {
			return refresh(ctx, s, slot, key)
		})
		if err != nil {
			return Member{}, err
		}
	}
	roles, err := s.assignments(ctx, scope, n, subject)
	if err != nil {
		return Member{}, err
	}
	if err := entry.snapshot.ValidateRoles(roles...); err != nil {
		return Member{}, err
	}
	return Member{n, roles, entry.snapshot.Grants(roles...), entry.definitions}, nil
}

// refresh rechecks the slot after joining the flight. A slow read must not
// evict another graph that filled the same slot while this query was running.
func refresh(ctx context.Context, s *Store, slot *atomic.Pointer[graph], key graphKey) (*graph, error) {
	old := slot.Load()
	if old != nil && old.graphKey == key {
		return old, nil
	}
	v, err := s.read(ctx, key.scope, key.revision, membership{})
	if err != nil {
		return nil, err
	}
	entry := &graph{key, v.snapshot, v.data.Roles}
	if old == nil || old.scope != key.scope || old.revision < key.revision {
		slot.CompareAndSwap(old, entry)
	}
	return entry, nil
}
