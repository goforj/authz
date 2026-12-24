// Package authzadmin exposes the published role administration API.
// New applications can use github.com/goforj/authz/rbac directly.
package authzadmin

import (
	"database/sql"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
)

// Store shares the same role history, caches and transactions as rbac.Store.
type Store = rbac.Store

// View represents a single revision of a scope.
type View = rbac.View

// Change describes an edit to apply as part of a batch.
type Change = rbac.Change

// Scope selects a tenant for role administration.
type Scope = rbac.Scope

// Editor attributes edits to an actor within a scope.
type Editor = rbac.Editor

// Dialect selects the database syntax.
type Dialect = rbac.Dialect

const (
	// SQLite selects SQLite 3.
	SQLite = rbac.SQLite
	// MySQL selects MySQL 8 with InnoDB.
	MySQL = rbac.MySQL
	// Postgres selects PostgreSQL.
	Postgres = rbac.Postgres
)

var (
	// ErrNotFound identifies a missing revision.
	ErrNotFound = rbac.ErrNotFound
	// ErrInvalid identifies an invalid revision or edit.
	ErrInvalid = rbac.ErrInvalid
	// ErrInUse identifies a role that still has dependents.
	ErrInUse = rbac.ErrInUse
)

// NewMemory creates an in-process store.
func NewMemory() *Store { return rbac.NewMemory() }

// NewSQL opens a store with the default table prefix.
func NewSQL(db *sql.DB, dialect Dialect) (*Store, error) {
	return rbac.NewSQL(db, dialect)
}

// NewSQLWithPrefix opens a store with an application-owned table prefix.
func NewSQLWithPrefix(db *sql.DB, dialect Dialect, prefix string) (*Store, error) {
	return rbac.NewSQLWithPrefix(db, dialect, prefix)
}

// Create adds a role with its initial permissions.
func Create(name authz.Role, keys ...authz.Permission) Change {
	return rbac.Create(name, keys...)
}

// Delete removes an unused role.
func Delete(name authz.Role) Change { return rbac.Delete(name) }

// Grant gives a role direct permissions.
func Grant(name authz.Role, keys ...authz.Permission) Change {
	return rbac.Grant(name, keys...)
}

// Revoke removes direct permissions from a role.
func Revoke(name authz.Role, keys ...authz.Permission) Change {
	return rbac.Revoke(name, keys...)
}

// Inherit gives a role the permissions of its parents.
func Inherit(child authz.Role, parents ...authz.Role) Change {
	return rbac.Inherit(child, parents...)
}

// Detach removes parent relationships from a role.
func Detach(child authz.Role, parents ...authz.Role) Change {
	return rbac.Detach(child, parents...)
}

// Assign gives a subject the specified roles.
func Assign(subject string, roles ...authz.Role) Change {
	return rbac.Assign(subject, roles...)
}

// Remove removes direct role assignments from a subject.
func Remove(subject string, roles ...authz.Role) Change {
	return rbac.Remove(subject, roles...)
}
