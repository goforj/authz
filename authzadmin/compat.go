// Package authzadmin retains the original role administration API.
//
// Deprecated: Use github.com/goforj/authz/rbac. Existing stores, changes,
// views and SQL histories can be used directly with either import path.
package authzadmin

import (
	"database/sql"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
)

// Store preserves compatibility with rbac.Store.
type Store = rbac.Store

// View preserves compatibility with rbac.View.
type View = rbac.View

// Scope preserves compatibility with rbac.Scope.
type Scope = rbac.Scope

// Editor preserves compatibility with rbac.Editor.
type Editor = rbac.Editor

// Change preserves compatibility with rbac.Change.
type Change = rbac.Change

// Dialect preserves compatibility with rbac.Dialect.
type Dialect = rbac.Dialect

// SQLite preserves compatibility with rbac.SQLite.
const SQLite = rbac.SQLite

// MySQL preserves compatibility with rbac.MySQL.
const MySQL = rbac.MySQL

// Postgres preserves compatibility with rbac.Postgres.
const Postgres = rbac.Postgres

// ErrInvalid preserves compatibility with rbac.ErrInvalid.
var ErrInvalid = rbac.ErrInvalid

// ErrInUse preserves compatibility with rbac.ErrInUse.
var ErrInUse = rbac.ErrInUse

// ErrNotFound preserves compatibility with rbac.ErrNotFound.
var ErrNotFound = rbac.ErrNotFound

// NewMemory delegates to rbac.NewMemory.
func NewMemory() *Store { return rbac.NewMemory() }

// Create delegates to rbac.Create.
func Create(name authz.Role, keys ...authz.Permission) Change { return rbac.Create(name, keys...) }

// Delete delegates to rbac.Delete.
func Delete(name authz.Role) Change { return rbac.Delete(name) }

// Grant delegates to rbac.Grant.
func Grant(name authz.Role, keys ...authz.Permission) Change { return rbac.Grant(name, keys...) }

// Revoke delegates to rbac.Revoke.
func Revoke(name authz.Role, keys ...authz.Permission) Change { return rbac.Revoke(name, keys...) }

// Inherit delegates to rbac.Inherit.
func Inherit(child authz.Role, parents ...authz.Role) Change { return rbac.Inherit(child, parents...) }

// Detach delegates to rbac.Detach.
func Detach(child authz.Role, parents ...authz.Role) Change { return rbac.Detach(child, parents...) }

// Assign delegates to rbac.Assign.
func Assign(subject string, roles ...authz.Role) Change { return rbac.Assign(subject, roles...) }

// Remove delegates to rbac.Remove.
func Remove(subject string, roles ...authz.Role) Change { return rbac.Remove(subject, roles...) }

// NewSQL delegates to rbac.NewSQL.
func NewSQL(db *sql.DB, dialect Dialect) (*Store, error) { return rbac.NewSQL(db, dialect) }

// NewSQLWithPrefix delegates to rbac.NewSQLWithPrefix.
func NewSQLWithPrefix(db *sql.DB, dialect Dialect, prefix string) (*Store, error) {
	return rbac.NewSQLWithPrefix(db, dialect, prefix)
}
