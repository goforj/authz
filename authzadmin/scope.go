package authzadmin

import (
	"context"

	"github.com/goforj/authz"
)

// Scope binds reads and edits to one organization.
type Scope struct {
	store *Store
	key   string
}

// Scope selects a tenant without performing I/O.
func (s *Store) Scope(key string) Scope { return Scope{s, key} }

// Read loads the current view for an authorization check.
func (s Scope) Read(ctx context.Context) (View, error) { return s.store.Read(ctx, s.key) }

// Editor attributes individual changes to a trusted actor.
// Use Store.Apply when authorization depends on a previously checked revision.
type Editor struct {
	scope Scope
	actor string
}

// As records who made each edit. The caller must authorize the actor first.
func (s Scope) As(actor string) Editor { return Editor{s, actor} }

// edit obtains an expected revision without retrying conflicts.
func (e Editor) edit(ctx context.Context, members membership, c Change) error {
	if !valid(e.actor) || (members.subject != "" && !valid(members.subject)) {
		return ErrInvalid
	}
	old, err := e.scope.store.read(ctx, e.scope.key, 0, members)
	if err != nil {
		return err
	}
	_, err = e.scope.store.publish(ctx, e.scope.key, e.actor, old, c)
	return err
}

// CreateRole creates a role with optional direct permissions.
func (e Editor) CreateRole(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, membership{}, Create(role, keys...))
}

// DeleteRole deletes an unreferenced role.
func (e Editor) DeleteRole(ctx context.Context, role authz.Role) error {
	return e.edit(ctx, membership{all: true}, Delete(role))
}

// Grant adds direct permissions.
func (e Editor) Grant(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, membership{}, Grant(role, keys...))
}

// Revoke removes direct permissions.
func (e Editor) Revoke(ctx context.Context, role authz.Role, keys ...authz.Permission) error {
	return e.edit(ctx, membership{}, Revoke(role, keys...))
}

// Assign adds roles to a member.
func (e Editor) Assign(ctx context.Context, subject string, roles ...authz.Role) error {
	return e.edit(ctx, membership{subject: subject}, Assign(subject, roles...))
}

// Remove removes roles from a member.
func (e Editor) Remove(ctx context.Context, subject string, roles ...authz.Role) error {
	return e.edit(ctx, membership{subject: subject}, Remove(subject, roles...))
}

// Inherit adds parent roles.
func (e Editor) Inherit(ctx context.Context, child authz.Role, parents ...authz.Role) error {
	return e.edit(ctx, membership{}, Inherit(child, parents...))
}

// Detach removes parent roles.
func (e Editor) Detach(ctx context.Context, child authz.Role, parents ...authz.Role) error {
	return e.edit(ctx, membership{}, Detach(child, parents...))
}
