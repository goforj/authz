package rbac

import (
	"context"
	"slices"

	"github.com/goforj/authz"
	"github.com/goforj/authz/internal/identifier"
)

// Scope binds reads and edits to one organization.
type Scope struct {
	store *Store
	key   string
}

// Scope selects a tenant without performing I/O.
func (s *Store) Scope(key string) Scope { return Scope{s, key} }

// Read loads all members for administration. Use Store.Lookup for one member.
func (s Scope) Read(ctx context.Context) (View, error) { return s.store.Read(ctx, s.key) }

// Editor attributes individual changes to a trusted actor.
// Use Editor.Apply when authorization depends on a previously checked revision.
type Editor struct {
	scope Scope
	actor string
}

// As records who made each edit. The caller must authorize the actor first.
func (s Scope) As(actor string) Editor { return Editor{s, actor} }

// Apply commits a revision-checked batch without returning a full administrative view.
// SQL and ORM read only the named subjects' assignments, in batches. Deleting
// a role requires all assignments so an unrelated member cannot lose access.
func (e Editor) Apply(ctx context.Context, expected uint64, changes ...Change) error {
	return e.edit(ctx, &expected, changes...)
}

// edit selects the smallest view that can validate every change in this batch.
func (e Editor) edit(ctx context.Context, expected *uint64, changes ...Change) error {
	if !identifier.Valid(e.actor) || len(changes) == 0 || (expected != nil && *expected >= 1<<63-1) {
		return ErrInvalid
	}
	members, err := affectedMembers(changes)
	if err != nil {
		return err
	}
	old, err := e.scope.store.read(ctx, e.scope.key, 0, members)
	if err != nil {
		return err
	}
	if expected != nil && old.revision != *expected {
		return authz.ErrConflict
	}
	_, err = e.scope.store.publish(ctx, e.scope.key, e.actor, old, changes...)
	return err
}

// affectedMembers deduplicates the read set without reordering edits. Keep
// single-subject changes allocation-free, including a remove followed by an add.
func affectedMembers(changes []Change) (membership, error) {
	var first string
	var others []string
	var all bool
	for _, change := range changes {
		all = all || change.deletesRole
		subject := change.subject
		if subject == "" || subject == first {
			continue
		}
		if !identifier.Valid(subject) {
			return membership{}, ErrInvalid
		}
		if first == "" {
			first = subject
		} else if !all {
			others = append(others, subject)
		}
	}
	if all {
		return membership{All: true}, nil
	}
	if len(others) == 0 {
		return membership{Subject: first}, nil
	}
	subjects := append(others, first)
	slices.Sort(subjects)
	return membership{All: true, Filter: slices.Compact(subjects)}, nil
}

// CreateRole creates a role with optional direct permissions.
func (e Editor) CreateRole(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, nil, Create(role, keys...))
}

// DeleteRole deletes an unreferenced role.
func (e Editor) DeleteRole(ctx context.Context, role authz.Role) error {
	return e.edit(ctx, nil, Delete(role))
}

// Grant adds direct permissions.
func (e Editor) Grant(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, nil, Grant(role, keys...))
}

// Revoke removes direct permissions.
func (e Editor) Revoke(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, nil, Revoke(role, keys...))
}

// Assign adds roles to a member.
func (e Editor) Assign(ctx context.Context, subject string, roles ...authz.Role) error {
	return e.edit(ctx, nil, Assign(subject, roles...))
}

// Remove removes roles from a member.
func (e Editor) Remove(ctx context.Context, subject string, roles ...authz.Role) error {
	return e.edit(ctx, nil, Remove(subject, roles...))
}

// Inherit adds parent roles.
func (e Editor) Inherit(ctx context.Context, child authz.Role, parents ...authz.Role) error {
	return e.edit(ctx, nil, Inherit(child, parents...))
}

// Detach removes parent roles.
func (e Editor) Detach(ctx context.Context, child authz.Role, parents ...authz.Role) error {
	return e.edit(ctx, nil, Detach(child, parents...))
}
