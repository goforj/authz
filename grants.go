package authz

import (
	"errors"
	"math/bits"
	"slices"
)

// Grants holds an immutable set of effective permissions for one operation.
// The zero value grants nothing. Resolve a new set after membership or policy changes.
type Grants struct{ keys []Permission }

// NewGrants validates permissions from a trusted external source.
// Duplicate permissions count once. The caller retains ownership of the input.
func NewGrants(permissions ...Permission) (Grants, error) {
	if len(permissions) > maxKeys {
		return Grants{}, errors.New("authz: too many grants")
	}
	for _, p := range permissions {
		if !validKey(string(p)) {
			return Grants{}, errors.New("authz: invalid grant")
		}
	}
	keys := slices.Clone(permissions)
	slices.Sort(keys)
	return Grants{slices.Compact(keys)}, nil
}

// Allows tests a permission without allocating or contacting a store.
func (g Grants) Allows(p Permission) bool {
	_, ok := slices.BinarySearch(g.keys, p)
	return ok
}

// Require returns ErrDenied if p is absent, ready to return from a typed policy.
func (g Grants) Require(p Permission) error {
	if !g.Allows(p) {
		return ErrDenied
	}
	return nil
}

// Permissions returns an independently editable list in ascending key order.
func (g Grants) Permissions() []Permission { return slices.Clone(g.keys) }

// Grants combines the given roles for a batch of checks or a frontend response.
// For a single decision, Snapshot.Allows avoids constructing the union.
func (s Snapshot) Grants(roles ...Role) Grants {
	var union []uint64
	for _, r := range roles {
		mask, ok := s.masks[r]
		if !ok {
			continue
		}
		if union == nil {
			union = slices.Clone(mask)
			continue
		}
		for i, m := range mask {
			union[i] |= m
		}
	}
	return Grants{s.permissions(union)}
}

// permissions visits only set bits in each word to export sparse grants.
func (s Snapshot) permissions(mask []uint64) []Permission {
	var out []Permission
	for i, word := range mask {
		for word != 0 {
			out = append(out, s.keys[i*64+bits.TrailingZeros64(word)])
			word &= word - 1
		}
	}
	slices.Sort(out)
	return out
}

// Catalog returns a detached copy for an editor. Role grants are unique and sorted.
// Publish with Access.Replace using the revision of this same snapshot.
func (s Snapshot) Catalog() Catalog {
	c := Catalog{Permissions: slices.Clone(s.keys), Roles: make(map[Role][]Permission, len(s.masks))}
	for role, mask := range s.masks {
		c.Roles[role] = s.permissions(mask)
	}
	return c
}

// Grants resolves a member's roles against a single current revision.
func (a *Access) Grants(roles ...Role) Grants { return a.Snapshot().Grants(roles...) }

// Can reports whether p is granted, just like Allows.
func (g Grants) Can(p Permission) bool { return g.Allows(p) }

// CanAny reports whether at least one of the requested permissions is granted.
// An empty request returns false.
func (g Grants) CanAny(keys ...Permission) bool {
	for _, key := range keys {
		if g.Can(key) {
			return true
		}
	}
	return false
}

// CanAll requires a nonempty list and a grant for every requested permission.
func (g Grants) CanAll(keys ...Permission) bool {
	for _, key := range keys {
		if !g.Can(key) {
			return false
		}
	}
	return len(keys) > 0
}
