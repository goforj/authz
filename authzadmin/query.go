package authzadmin

import (
	"maps"
	"slices"

	"github.com/goforj/authz"
)

// Scope identifies the organization or other boundary this revision belongs to.
func (v View) Scope() string { return v.scope }

// RoleNames lists the scope's roles in sorted order, including roles without grants.
func (v View) RoleNames() []authz.Role { return v.snapshot.RoleNames() }

// Permissions lists the sorted permission keys granted by at least one role.
func (v View) Permissions() []authz.Permission { return v.snapshot.Permissions() }

// Subjects lists sorted identifiers with at least one assignment in this scope.
func (v View) Subjects() []string { return slices.Sorted(maps.Keys(v.data.Members)) }

// RolesWithPermission lists sorted roles granting p directly or through inheritance.
// An unknown key returns authz.ErrUnknownPermission.
func (v View) RolesWithPermission(p authz.Permission) ([]authz.Role, error) {
	return v.snapshot.RolesWithPermission(p)
}

// SubjectsWithRole lists direct assignments in sorted order. Inheriting a role's
// permissions does not assign that role. Unknown roles return authz.ErrUnknownRole.
func (v View) SubjectsWithRole(r authz.Role) ([]string, error) {
	if err := v.snapshot.ValidateRoles(r); err != nil {
		return nil, err
	}
	return v.matchingSubjects(func(roles []authz.Role) bool { return slices.Contains(roles, r) }), nil
}

// SubjectsWithPermission lists sorted subjects with a direct or inherited grant.
// Unknown keys return authz.ErrUnknownPermission. Record policies still apply.
func (v View) SubjectsWithPermission(p authz.Permission) ([]string, error) {
	if err := v.snapshot.ValidatePermissions(p); err != nil {
		return nil, err
	}
	return v.matchingSubjects(func(roles []authz.Role) bool { return v.snapshot.Allows(roles, p) }), nil
}

// matchingSubjects visits each subject once even if several assignments match.
func (v View) matchingSubjects(match func([]authz.Role) bool) []string {
	var names []string
	for subject, roles := range v.data.Members {
		if match(roles) {
			names = append(names, subject)
		}
	}
	slices.Sort(names)
	return names
}
