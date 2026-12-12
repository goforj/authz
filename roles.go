package authz

import (
	"errors"
	"fmt"
	"slices"
)

// Definition describes one role's direct permissions and inherited roles.
// Construct it with Role.Can or Role.Inherits.
type Definition struct {
	role    Role
	direct  []Permission
	parents []Role
}

// Can declares a role's direct grants. NewRoles infers the permission catalog.
func (r Role) Can(keys ...Permission) Definition {
	return Definition{role: r, direct: slices.Clone(keys)}
}

// Inherits declares a role that receives its permissions entirely from other roles.
func (r Role) Inherits(parents ...Role) Definition {
	return r.Can().Inherits(parents...)
}

// Inherits adds parent roles to a copy of this definition. Declaration order does not matter.
func (d Definition) Inherits(parents ...Role) Definition {
	d.parents = slices.Concat(d.parents, parents)
	return d
}

// MustNew builds a static catalog and panics on a configuration mistake.
// Use NewRoles for definitions that can fail at runtime.
func MustNew(definitions ...Definition) *Access {
	a, err := NewRoles(definitions...)
	if err != nil {
		panic(err)
	}
	return a
}

// NewRoles builds a catalog from direct grants and transitive role inheritance.
// It rejects duplicate roles, unknown parents and cycles. Snapshot.Catalog
// exports the effective permissions, so retain the definitions to edit inheritance.
func NewRoles(definitions ...Definition) (*Access, error) {
	s, err := compileRoles(definitions, 1)
	if err != nil {
		return nil, err
	}
	return newAccess(s), nil
}

// ReplaceRoles recomputes all inherited grants from a complete set of definitions.
// The current revision remains unchanged on conflict or validation error.
func (a *Access) ReplaceRoles(expected uint64, definitions ...Definition) error {
	return a.replace(expected, func(revision uint64) (*Snapshot, error) { return compileRoles(definitions, revision) })
}

// compileRoles infers keys only from direct grants and resolves the graph once per edit.
func compileRoles(definitions []Definition, revision uint64) (*Snapshot, error) {
	if len(definitions) > maxKeys {
		return nil, errors.New("authz: too many roles")
	}
	c := Catalog{Roles: make(map[Role][]Permission, len(definitions))}
	seen := make(map[Permission]bool)
	parents := make(map[Role][]Role, len(definitions))
	for _, d := range definitions {
		if _, ok := c.Roles[d.role]; ok {
			return nil, fmt.Errorf("authz: duplicate role %q", d.role)
		}
		c.Roles[d.role] = d.direct
		parents[d.role] = d.parents
		for _, key := range d.direct {
			if !seen[key] {
				if len(seen) == maxKeys {
					return nil, errors.New("authz: too many permissions")
				}
				seen[key] = true
				c.Permissions = append(c.Permissions, key)
			}
		}
	}
	s, err := compile(c, revision)
	if err != nil {
		return nil, err
	}
	s.parents = parents
	s.direct = make(map[Role][]uint64)
	for role, inherited := range parents {
		if len(inherited) > 0 {
			s.direct[role] = slices.Clone(s.masks[role])
		}
	}
	if err := s.inherit(parents); err != nil {
		return nil, err
	}
	return s, nil
}

// inherit merges each completed parent mask before publishing the snapshot.
func (s *Snapshot) inherit(parents map[Role][]Role) error {
	const (
		visiting = 1
		done     = 2
	)
	state := make(map[Role]uint8, len(parents))
	var visit func(Role) error
	visit = func(role Role) error {
		switch state[role] {
		case visiting:
			return fmt.Errorf("authz: inheritance cycle at %q", role)
		case done:
			return nil
		}
		state[role] = visiting
		for _, parent := range parents[role] {
			mask, ok := s.masks[parent]
			if !ok {
				return fmt.Errorf("authz: role %q inherits unknown role %q", role, parent)
			}
			if err := visit(parent); err != nil {
				return err
			}
			for i, bits := range mask {
				s.masks[role][i] |= bits
			}
		}
		state[role] = done
		return nil
	}
	for role := range parents {
		if err := visit(role); err != nil {
			return err
		}
	}
	return nil
}
