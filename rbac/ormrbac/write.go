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
		return insertFacts(ctx, tx, scope, rev, opened)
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

// insertFacts groups each relationship by model. InsertMany handles dialect
// parameter limits and verifies that the database accepted every row.
func insertFacts(ctx context.Context, tx orm.DB, scope string, n int64, opened map[driver.Fact]int) error {
	var roles []records.Role
	var permissions []records.Permission
	var grants []records.Grant
	var parents []records.Parent
	var assignments []records.Assignment
	for f, pos := range opened {
		switch f.Kind {
		case driver.RoleName:
			roles = append(roles, records.Role{ScopeKey: scope, Revision: n, RoleKey: f.Owner})
		case driver.PermissionName:
			permissions = append(permissions, records.Permission{ScopeKey: scope, Revision: n, PermissionKey: f.Owner})
		case driver.Grant:
			grants = append(grants, records.Grant{ScopeKey: scope, Revision: n, RoleKey: f.Owner, PermissionKey: f.Target, PositionIndex: int64(pos)})
		case driver.ParentRole:
			parents = append(parents, records.Parent{ScopeKey: scope, Revision: n, RoleKey: f.Owner, ParentKey: f.Target, PositionIndex: int64(pos)})
		case driver.Assignment:
			assignments = append(assignments, records.Assignment{ScopeKey: scope, Revision: n, SubjectKey: f.Owner, RoleKey: f.Target, PositionIndex: int64(pos)})
		default:
			return rbac.ErrInvalid
		}
	}
	if err := tx.Query[records.Role]().InsertMany(ctx, roles); err != nil {
		return err
	}
	if err := tx.Query[records.Permission]().InsertMany(ctx, permissions); err != nil {
		return err
	}
	if err := tx.Query[records.Grant]().InsertMany(ctx, grants); err != nil {
		return err
	}
	if err := tx.Query[records.Parent]().InsertMany(ctx, parents); err != nil {
		return err
	}
	return tx.Query[records.Assignment]().InsertMany(ctx, assignments)
}
