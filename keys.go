package authz

import (
	"errors"
	"fmt"
	"strings"

	"github.com/goforj/authz/internal/identifier"
)

// Resource groups permissions under a single application-defined name.
// It does not register permissions or imply wildcard access.
type Resource string

// Permission joins two nonempty, dot-free components as "resource.action".
// Invalid components or a key longer than 256 bytes yield the empty permission,
// which cannot be registered or granted. Use Permission directly for other formats.
func (r Resource) Permission(action string) Permission {
	if !identifier.Valid(string(r)) || !identifier.Valid(action) || strings.Contains(string(r), ".") || strings.Contains(action, ".") || len(r)+1+len(action) > identifier.MaxBytes {
		return ""
	}
	return Permission(string(r) + "." + action)
}

// ErrUnknownPermission identifies a permission absent from the checked revision.
var ErrUnknownPermission = errors.New("authz: unknown permission")

// ErrUnknownRole identifies a role absent from the checked revision.
var ErrUnknownRole = errors.New("authz: unknown role")

// ValidatePermissions checks references against the catalog, including permissions
// that no role currently grants. It does not authorize an operation.
func (s Snapshot) ValidatePermissions(keys ...Permission) error {
	for _, key := range keys {
		if _, ok := s.index[key]; !ok {
			return fmt.Errorf("%w %q", ErrUnknownPermission, key)
		}
	}
	return nil
}

// ValidateRoles checks membership keys against this revision, including roles
// that currently have no grants. An empty assignment is valid.
func (s Snapshot) ValidateRoles(roles ...Role) error {
	for _, role := range roles {
		if _, ok := s.masks[role]; !ok {
			return fmt.Errorf("%w %q", ErrUnknownRole, role)
		}
	}
	return nil
}

// Check distinguishes unknown keys from an ordinary denial. It validates every
// role before checking grants, even when the first role grants the permission.
// Use Allows when unknown roles should contribute no grants without an error.
func (s Snapshot) Check(roles []Role, p Permission) (bool, error) {
	if err := s.ValidatePermissions(p); err != nil {
		return false, err
	}
	if err := s.ValidateRoles(roles...); err != nil {
		return false, err
	}
	return s.Allows(roles, p), nil
}

// Check validates role and permission names against the same revision used
// for the decision. Unknown keys return false and a configuration error.
func (a *Access) Check(roles []Role, p Permission) (bool, error) {
	return a.Snapshot().Check(roles, p)
}
