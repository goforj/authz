package rbac

import (
	"context"
	"hash/maphash"
	"sync"
	"sync/atomic"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac/internal/driver"
)

// graphs bounds retained catalogs independently of the number of tenants and subjects.
// Hash collisions evict entries. A full key comparison always precedes use.
type graphs struct {
	seed   maphash.Seed
	source driver.Backend
	slots  [256]graphSlot
}

type graphSlot struct {
	mu      sync.Mutex
	current atomic.Pointer[graph]
}

type graph struct {
	scope    string
	revision uint64
	snapshot authz.Snapshot
}

// grants pins a fresh revision before consulting the local catalog or membership.
func (g *graphs) grants(ctx context.Context, s *Store, scope, subject string, n uint64) (authz.Grants, error) {
	if n == 0 {
		head, err := g.source.Head(ctx, scope)
		if err != nil || head == 0 {
			return authz.Grants{}, err
		}
		n = head
	}
	slot := &g.slots[maphash.String(g.seed, scope)%uint64(len(g.slots))]
	entry := slot.current.Load()
	if entry == nil || entry.scope != scope || entry.revision != n {
		var err error
		entry, err = slot.refresh(ctx, s, scope, n)
		if err != nil {
			return authz.Grants{}, err
		}
	}
	roles, err := g.source.Assignments(ctx, scope, n, subject)
	if err != nil {
		return authz.Grants{}, err
	}
	if err := entry.snapshot.ValidateRoles(roles...); err != nil {
		return authz.Grants{}, err
	}
	return entry.snapshot.Grants(roles...), nil
}

// refresh coalesces concurrent first reads without serializing hits on other scopes.
func (slot *graphSlot) refresh(ctx context.Context, s *Store, scope string, n uint64) (*graph, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if old := slot.current.Load(); old != nil && old.scope == scope && old.revision == n {
		return old, nil
	}
	v, err := s.read(ctx, scope, n, membership{})
	if err != nil {
		return nil, err
	}
	entry := &graph{scope, n, v.snapshot}
	slot.current.Store(entry)
	return entry, nil
}
