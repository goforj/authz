package authz

import (
	"maps"
	"slices"
)

// RoleNames returns sorted role names, including roles without grants.
func (s Snapshot) RoleNames() []Role { return slices.Sorted(maps.Keys(s.masks)) }

// Permissions returns a sorted copy of all registered keys, including unassigned ones.
func (s Snapshot) Permissions() []Permission {
	keys := slices.Clone(s.keys)
	slices.Sort(keys)
	return keys
}

// RolesWithPermission lists roles granting p directly or through inheritance.
// Unknown keys return ErrUnknownPermission so a typo cannot look like an empty report.
func (s Snapshot) RolesWithPermission(p Permission) ([]Role, error) {
	if err := s.ValidatePermissions(p); err != nil {
		return nil, err
	}
	var roles []Role
	index := s.index[p]
	for r, mask := range s.masks {
		if hasBit(mask, index) {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	return roles, nil
}
