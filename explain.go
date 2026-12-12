package authz

import "slices"

// Decision explains a catalog grant. Record-specific policies may still refuse access.
type Decision struct {
	// Permission identifies the requested operation.
	Permission Permission
	// Allowed reports the result for this revision.
	Allowed bool
	// Revision identifies the snapshot used for the decision.
	Revision uint64
	// Path runs from an assigned role to the role that granted Permission.
	// It is empty on denial and safe for the caller to modify.
	Path []Role
	// Reason is a short diagnostic for trusted operators.
	Reason string
}

// Explain checks the current revision and traces a grant to its source.
func (a *Access) Explain(roles []Role, p Permission) Decision { return a.Snapshot().Explain(roles, p) }

// Explain returns a shortest grant path. Ties follow input role order, then
// parent declaration order. Use Allows for ordinary checks without tracing.
func (s Snapshot) Explain(roles []Role, p Permission) Decision {
	d := Decision{Permission: p, Revision: s.revision}
	i, ok := s.index[p]
	if !ok {
		d.Reason = "unknown permission"
		return d
	}
	if len(roles) == 0 {
		d.Reason = "no assigned roles"
		return d
	}
	previous := make(map[Role]Role)
	var queue []Role
	enqueue := func(role, child Role) {
		if _, seen := previous[role]; seen {
			return
		}
		if mask, known := s.masks[role]; known && hasBit(mask, i) {
			previous[role] = child
			queue = append(queue, role)
		}
	}
	for _, r := range roles {
		enqueue(r, "")
	}
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		if direct, child := s.direct[r]; !child || hasBit(direct, i) {
			d.Allowed = true
			for ; r != ""; r = previous[r] {
				d.Path = append(d.Path, r)
			}
			slices.Reverse(d.Path)
			d.Reason = "direct grant"
			if len(d.Path) > 1 {
				d.Reason = "inherited grant"
			}
			return d
		}
		for _, parent := range s.parents[r] {
			enqueue(parent, r)
		}
	}
	d.Reason = "no matching grant"
	return d
}

// hasBit keeps trace and enforcement lookups on the same compiled permission index.
func hasBit(mask []uint64, i int) bool { return mask[i/64]&(uint64(1)<<(i%64)) != 0 }
