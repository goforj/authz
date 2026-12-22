package rbac

import (
	"errors"
	"slices"

	"github.com/goforj/authz"
	"github.com/goforj/authz/internal/identifier"
)

// Change is a reusable edit for Store.Apply. The zero value is invalid.
type Change struct {
	apply       func(record) error
	subject     string
	deletesRole bool
}

// Create registers a new role with optional direct grants.
func Create(name authz.Role, keys ...authz.Permission) Change {
	owned := slices.Clone(keys)
	return Change{apply: func(rec record) error {
		if _, exists := rec.Roles[name]; exists {
			return errors.New("rbac: role already exists")
		}
		rec.Roles[name] = role{Grants: merge(nil, owned, true)}
		return nil
	}}
}

// Delete removes an unreferenced role. Detach parents and remove assignments first.
func Delete(name authz.Role) Change {
	return Change{deletesRole: true, apply: func(rec record) error {
		if _, exists := rec.Roles[name]; !exists {
			return authz.ErrUnknownRole
		}
		for _, r := range rec.Roles {
			if slices.Contains(r.Parents, name) {
				return ErrInUse
			}
		}
		for _, roles := range rec.Members {
			if slices.Contains(roles, name) {
				return ErrInUse
			}
		}
		delete(rec.Roles, name)
		return nil
	}}
}

// Grant adds direct permissions. The application controls which keys editors may grant.
func Grant(name authz.Role, keys ...authz.Permission) Change { return permissions(name, keys, true) }

// Revoke removes direct grants only. A parent may still grant the same permission.
func Revoke(name authz.Role, keys ...authz.Permission) Change { return permissions(name, keys, false) }

// permissions rejects malformed removals as well as invalid additions.
func permissions(name authz.Role, keys []authz.Permission, add bool) Change {
	owned := slices.Clone(keys)
	return Change{apply: func(rec record) error {
		r, ok := rec.Roles[name]
		if !ok {
			return authz.ErrUnknownRole
		}
		if len(owned) == 0 {
			return ErrInvalid
		}
		if _, err := authz.NewGrants(owned...); err != nil {
			return err
		}
		r.Grants = merge(r.Grants, owned, add)
		rec.Roles[name] = r
		return nil
	}}
}

// Inherit adds parents to a role. Cycles prevent publication of the batch.
func Inherit(child authz.Role, parents ...authz.Role) Change {
	return links(child, "", parents, true, true)
}

// Detach removes parents without changing the child's direct grants.
func Detach(child authz.Role, parents ...authz.Role) Change {
	return links(child, "", parents, false, true)
}

// Assign adds roles to a member in this scope.
func Assign(subject string, roles ...authz.Role) Change {
	return links("", subject, roles, true, false)
}

// Remove revokes a member's direct role assignments.
func Remove(subject string, roles ...authz.Role) Change {
	return links("", subject, roles, false, false)
}

// links requires referenced roles to exist at this step of the batch.
func links(child authz.Role, subject string, roles []authz.Role, add, inherit bool) Change {
	owned := slices.Clone(roles)
	return Change{subject: subject, apply: func(rec record) error {
		if len(owned) == 0 {
			return ErrInvalid
		}
		for _, r := range owned {
			if _, ok := rec.Roles[r]; !ok {
				return authz.ErrUnknownRole
			}
		}
		if inherit {
			r, ok := rec.Roles[child]
			if !ok {
				return authz.ErrUnknownRole
			}
			r.Parents = merge(r.Parents, owned, add)
			rec.Roles[child] = r
			return nil
		}
		if !identifier.Valid(subject) {
			return ErrInvalid
		}
		next := merge(rec.Members[subject], owned, add)
		if len(next) == 0 {
			delete(rec.Members, subject)
		} else {
			rec.Members[subject] = next
		}
		return nil
	}}
}

// merge preserves declaration order for deterministic explanation paths.
func merge[T ~string](old, delta []T, add bool) []T {
	seen := make(map[T]bool, len(delta))
	if add {
		for _, v := range old {
			seen[v] = true
		}
		for _, v := range delta {
			if !seen[v] {
				old = append(old, v)
				seen[v] = true
			}
		}
		return old
	}
	for _, v := range delta {
		seen[v] = true
	}
	return slices.DeleteFunc(slices.Clone(old), func(v T) bool { return seen[v] })
}
