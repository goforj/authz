package ormrbac

import (
	"context"
	"fmt"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/internal/driver"
	"github.com/goforj/authz/rbac/ormrbac/internal/records"
	"goforj.dev/orm"
)

// Append claims the revision before publishing audit and relationship edits.
// A borrowed application transaction keeps ownership of the outer commit.
func (b *backend) Append(ctx context.Context, scope string, n uint64, before, after driver.Record) error {
	rev := int64(n)
	claimFailed := false
	closed, opened := driver.Diff(before, after)
	err := b.db.Transaction(ctx, func(tx orm.DB) error {
		claim := records.Revision{ScopeKey: scope, Revision: rev, Payload: []byte("v2")}
		if err := tx.Query[records.Revision]().Insert(ctx, &claim); err != nil {
			claimFailed = true
			return err
		}
		audit := records.Audit{ScopeKey: scope, Revision: rev, Actor: after.Actor, ChangedAt: after.Time}
		if err := tx.Query[records.Audit]().Insert(ctx, &audit); err != nil {
			return err
		}
		for f := range closed {
			if err := expire(ctx, tx, scope, rev, f); err != nil {
				return err
			}
		}
		for f, pos := range opened {
			if err := insert(ctx, tx, scope, rev, f, int64(pos)); err != nil {
				return err
			}
		}
		return nil
	})
	if claimFailed {
		if current, e := b.Head(ctx, scope); e == nil && current >= n {
			return authz.ErrConflict
		}
	}
	return err
}

type end[T any] int64

// Assignments preserves the original relationship for historical reads.
func (e end[T]) Assignments(*T) ([]string, []any) { return []string{"end_revision"}, []any{int64(e)} }

// closeRow rejects missing or overlapping live intervals before publication.
func closeRow[T any](ctx context.Context, q orm.Query[T], scope string, n int64) error {
	count, err := q.Where("scope_key = ?", scope).Where("end_revision IS NULL").Update(ctx, end[T](n))
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("%w: expected one active relationship, got %d", rbac.ErrInvalid, count)
	}
	return nil
}

// expire targets exactly the logical key of the prior version.
func expire(ctx context.Context, tx orm.DB, scope string, n int64, f driver.Fact) error {
	switch f.Kind {
	case driver.RoleName:
		return closeRow(ctx, tx.Query[records.Role]().Where("role_key = ?", f.Owner).Bound.Query, scope, n)
	case driver.PermissionName:
		return closeRow(ctx, tx.Query[records.Permission]().Where("permission_key = ?", f.Owner).Bound.Query, scope, n)
	case driver.Grant:
		return closeRow(ctx, tx.Query[records.Grant]().Where("role_key = ?", f.Owner).Where("permission_key = ?", f.Target).Bound.Query, scope, n)
	case driver.ParentRole:
		return closeRow(ctx, tx.Query[records.Parent]().Where("role_key = ?", f.Owner).Where("parent_key = ?", f.Target).Bound.Query, scope, n)
	case driver.Assignment:
		return closeRow(ctx, tx.Query[records.Assignment]().Where("subject_key = ?", f.Owner).Where("role_key = ?", f.Target).Bound.Query, scope, n)
	}
	return rbac.ErrInvalid
}

// insert starts a new interval without changing the previous revision.
func insert(ctx context.Context, tx orm.DB, scope string, n int64, f driver.Fact, pos int64) error {
	switch f.Kind {
	case driver.RoleName:
		return tx.Query[records.Role]().Insert(ctx, &records.Role{ScopeKey: scope, Revision: n, RoleKey: f.Owner})
	case driver.PermissionName:
		return tx.Query[records.Permission]().Insert(ctx, &records.Permission{ScopeKey: scope, Revision: n, PermissionKey: f.Owner})
	case driver.Grant:
		return tx.Query[records.Grant]().Insert(ctx, &records.Grant{ScopeKey: scope, Revision: n, RoleKey: f.Owner, PermissionKey: f.Target, PositionIndex: pos})
	case driver.ParentRole:
		return tx.Query[records.Parent]().Insert(ctx, &records.Parent{ScopeKey: scope, Revision: n, RoleKey: f.Owner, ParentKey: f.Target, PositionIndex: pos})
	case driver.Assignment:
		return tx.Query[records.Assignment]().Insert(ctx, &records.Assignment{ScopeKey: scope, Revision: n, SubjectKey: f.Owner, RoleKey: f.Target, PositionIndex: pos})
	}
	return rbac.ErrInvalid
}
