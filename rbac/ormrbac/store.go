// Package ormrbac persists revisioned roles and assignments with GoForj ORM.
package ormrbac

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/internal/driver"
	"github.com/goforj/authz/rbac/ormrbac/internal/records"
	"goforj.dev/orm"
)

// New binds an existing ORM session, including a transaction, to the writer.
// Apply Project migrations before use. Use Open for automatic SQL migration
// and shared grant caching on a committed pool.
func New(db orm.DB) *rbac.Store { return rbac.NewStore(&backend{db: db.Primary()}) }

// Open borrows a pool with the caller's ORM configuration. The prefix replaces
// authz_ on the seven logical tables. A separate cache namespace is required
// per database and prefix. A Policy or a Before or After hook may vary by
// request, so these configurations skip compiled graphs and reject WithCache
// and rbac.NewCached.
func Open(pool *sql.DB, config orm.Config, prefix string) (*rbac.Store, error) {
	schema, err := rbac.NewSQLWithPrefix(pool, rbac.Dialect(config.Dialect), prefix)
	if err != nil {
		return nil, err
	}
	if config.Table != nil || config.Resolve != nil {
		return nil, errors.New("ormrbac: use New with project migrations for routed sessions")
	}
	if prefix != "authz_" {
		config.Table = func(_ string, logical string) (string, error) {
			return prefix + strings.TrimPrefix(logical, "authz_"), nil
		}
	}
	cacheable := config.Policy == nil && config.Hooks.Before == nil && config.Hooks.After == nil
	return rbac.NewStore(&backend{db: orm.Open(pool, config).Primary(), schema: schema, cacheable: cacheable}), nil
}

type backend struct {
	db        orm.DB
	schema    *rbac.Store
	cacheable bool
}

// Migrate uses the same DDL and legacy backfill as existing SQL installations.
func (b *backend) Migrate(ctx context.Context) error {
	if b.schema == nil {
		return errors.New("ormrbac: use Project migrations or Open with a database pool")
	}
	return b.schema.Migrate(ctx)
}

// Cacheable excludes borrowed sessions and request-dependent ORM checks.
func (b *backend) Cacheable() bool { return b.cacheable }

// Head uses the composite primary key to read the most recent revision.
func (b *backend) Head(ctx context.Context, scope string) (uint64, error) {
	columns := records.Revisions()
	query := b.db.Query[records.Revision]().Filter(columns.ScopeKey.Eq(scope)).Sort(columns.Revision.Desc())
	revision, err := columns.Revision.From(query).First(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if revision <= 0 {
		return 0, rbac.ErrInvalid
	}
	return uint64(revision), nil
}

// visible pins every relation to the same history interval.
func visible[T any](q orm.Query[T], scope string, n int64) orm.Query[T] {
	return q.Where("scope_key = ?", scope).Where("revision <= ?", n).Where("end_revision IS NULL OR end_revision > ?", n)
}

// Load reads only the requested assignments and preserves grant explanation order.
func (b *backend) Load(ctx context.Context, scope string, n uint64, m driver.Membership) (uint64, driver.Record, error) {
	var empty driver.Record
	if n == 0 {
		head, err := b.Head(ctx, scope)
		if err != nil || head == 0 {
			return 0, empty, err
		}
		n = head
	}
	rev := int64(n)
	audit, err := b.db.Query[records.Audit]().ByID(ctx, records.AuditKey{ScopeKey: scope, Revision: rev})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, empty, rbac.ErrNotFound
	}
	if err != nil {
		return 0, empty, err
	}
	rec := driver.Record{Version: 1, Actor: audit.Actor, Time: audit.ChangedAt, Roles: map[authz.Role]driver.Role{}, Members: map[string][]authz.Role{}}
	names, err := visible(b.db.Query[records.Role]().Bound.Query, scope, rev).All(ctx)
	if err != nil {
		return 0, empty, err
	}
	for _, r := range names {
		rec.Roles[authz.Role(r.RoleKey)] = driver.Role{}
	}
	grants, err := visible(b.db.Query[records.Grant]().Bound.Query, scope, rev).OrderBy("role_key").OrderBy("position_index").All(ctx)
	if err != nil {
		return 0, empty, err
	}
	for _, g := range grants {
		k := authz.Role(g.RoleKey)
		role, ok := rec.Roles[k]
		if !ok {
			return 0, empty, rbac.ErrInvalid
		}
		role.Grants = append(role.Grants, authz.Permission(g.PermissionKey))
		rec.Roles[k] = role
	}
	parents, err := visible(b.db.Query[records.Parent]().Bound.Query, scope, rev).OrderBy("role_key").OrderBy("position_index").All(ctx)
	if err != nil {
		return 0, empty, err
	}
	for _, p := range parents {
		k := authz.Role(p.RoleKey)
		role, ok := rec.Roles[k]
		if !ok {
			return 0, empty, rbac.ErrInvalid
		}
		role.Parents = append(role.Parents, authz.Role(p.ParentKey))
		rec.Roles[k] = role
	}
	for batch := range m.Batches {
		a := records.Assignments()
		q := b.db.Query[records.Assignment]().Filter(a.ScopeKey.Eq(scope), a.Revision.Lte(rev), a.EndRevision.IsNull().Or(a.EndRevision.Gt(rev)))
		if len(batch) > 0 {
			q = q.Filter(a.SubjectKey.In(batch...))
		}
		rows, err := q.Sort(a.SubjectKey.Asc(), a.PositionIndex.Asc()).All(ctx)
		if err != nil {
			return 0, empty, err
		}
		for _, a := range rows {
			rec.Members[a.SubjectKey] = append(rec.Members[a.SubjectKey], authz.Role(a.RoleKey))
		}
	}
	return n, rec, nil
}

// Assignments reads one indexed membership at a previously pinned revision.
func (b *backend) Assignments(ctx context.Context, scope string, n uint64, subject string) ([]authz.Role, error) {
	a := records.Assignments()
	q := b.db.Query[records.Assignment]().Filter(a.ScopeKey.Eq(scope), a.SubjectKey.Eq(subject), a.Revision.Lte(int64(n)), a.EndRevision.IsNull().Or(a.EndRevision.Gt(int64(n)))).Sort(a.PositionIndex.Asc())
	rows, err := a.RoleKey.From(q).All(ctx)
	if err != nil {
		return nil, err
	}
	roles := make([]authz.Role, len(rows))
	for i, a := range rows {
		roles[i] = authz.Role(a)
	}
	return roles, nil
}
