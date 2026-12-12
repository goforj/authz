package authzadmin

import (
	"context"
	"errors"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
)

// CachedGrants reads the authoritative scope revision before consulting the
// directory. Give each database a distinct namespace and rotate it on restore.
// Failures propagate without falling back to an older revision.
func (s *Store) CachedGrants(ctx context.Context, directory *authzcache.Directory, scope, subject string) (authz.Grants, error) {
	if !valid(scope) || !valid(subject) {
		return authz.Grants{}, ErrInvalid
	}
	rev, err := s.backend.head(ctx, scope)
	if err != nil || rev == 0 {
		return authz.Grants{}, err
	}
	grants, err := directory.Grants(ctx, scope, subject, rev)
	if !errors.Is(err, authzcache.ErrMiss) {
		return grants, err
	}
	view, err := s.At(ctx, scope, rev)
	if err != nil {
		return authz.Grants{}, err
	}
	grants = view.Grants(subject)
	if err := directory.PutGrants(ctx, scope, subject, rev, grants); err != nil {
		return authz.Grants{}, err
	}
	return grants, nil
}

// head avoids decoding all assignments for a cache hit.
func (m *memory) head(ctx context.Context, scope string) (uint64, error) {
	rev, _, err := m.load(ctx, scope, 0)
	return rev, err
}

// head reads only the newest primary key under this scope.
func (d *database) head(ctx context.Context, scope string) (uint64, error) {
	var rev uint64
	err := d.db.QueryRowContext(ctx, d.bind("SELECT COALESCE(MAX(revision),0) FROM authz_revisions WHERE scope_key=?"), scope).Scan(&rev)
	return rev, err
}
