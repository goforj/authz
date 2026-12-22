package rbac

import (
	"context"

	"github.com/goforj/authz"
	"github.com/goforj/authz/internal/identifier"
)

// Member contains direct roles and their effective grants from one revision.
// The caller owns Roles. A role can be assigned without granting any permissions.
type Member struct {
	// Revision pins the definition and assignment together for a conditional edit.
	Revision uint64
	// Roles names the subject's direct assignments, including roles with no grants.
	Roles []authz.Role
	// Grants includes permissions inherited from other roles.
	Grants      authz.Grants
	definitions map[authz.Role]role
}

// Direct inspects a role in the scope before delegating it at this revision.
// The subject need not hold the role. Check Roles for actual assignments.
func (m Member) Direct(name authz.Role) ([]authz.Permission, []authz.Role, bool) {
	return direct(m.definitions, name)
}

// Lookup resolves direct roles and effective permissions at one revision.
// The caller can edit the returned roles without changing future decisions.
func (s *Store) Lookup(ctx context.Context, scope, subject string) (Member, error) {
	member, err := s.lookup(ctx, scope, subject)
	if s.local == nil || s.local.mode != PerUser {
		member.Roles = append([]authz.Role(nil), member.Roles...)
	}
	return member, err
}

// lookup lends immutable roles to Grants and rejects results that arrive after cancellation.
func (s *Store) lookup(ctx context.Context, scope, subject string) (Member, error) {
	if !identifier.Valid(scope) || !identifier.Valid(subject) {
		return Member{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Member{}, err
	}
	var member Member
	var err error
	if s.local != nil {
		member, err = s.local.lookup(ctx, s, scope, subject)
	} else {
		member, err = s.resolve(ctx, scope, subject, 0)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return Member{}, err
	}
	return member, nil
}

// resolve shares the same committed graph between Lookup and Grants. A
// directory fill can request a specific revision while new edits are underway.
func (s *Store) resolve(ctx context.Context, scope, subject string, rev uint64) (Member, error) {
	if s.graphs != nil {
		return s.graphs.lookup(ctx, s, scope, subject, rev)
	}
	var view *View
	if m, ok := s.backend.(*memory); ok {
		view = m.current(scope, rev)
	}
	if view == nil {
		v, err := s.read(ctx, scope, rev, membership{Subject: subject})
		if err != nil {
			return Member{}, err
		}
		view = &v
	}
	roles := view.data.Members[subject]
	return Member{view.revision, roles, view.snapshot.Grants(roles...), view.data.Roles}, nil
}
