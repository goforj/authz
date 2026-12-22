// Package driver shares revision semantics across the first-party RBAC stores.
package driver

import (
	"context"
	"slices"

	"github.com/goforj/authz"
)

// Backend supplies the persistence operations used by an RBAC store.
type Backend interface {
	Cacheable() bool
	Assignments(context.Context, string, uint64, string) ([]authz.Role, error)
	Migrate(context.Context) error
	Head(context.Context, string) (uint64, error)
	Load(context.Context, string, uint64, Membership) (uint64, Record, error)
	Append(context.Context, string, uint64, Record, Record) error
}

// Membership selects assignments at one revision. The zero value reads only
// the role graph. Subject selects a point lookup. All requests the scope's
// assignments, optionally restricted to the distinct keys in Filter.
type Membership struct {
	All     bool
	Subject string
	Filter  []string
}

// Batches keeps each query below SQLite's 999-parameter limit, including
// the scope and revision predicates. A nil batch requests the entire scope.
func (m Membership) Batches(yield func([]string) bool) {
	switch {
	case len(m.Filter) > 0:
		for batch := range slices.Chunk(m.Filter, 500) {
			if !yield(batch) {
				return
			}
		}
	case m.All:
		yield(nil)
	case m.Subject != "":
		yield([]string{m.Subject})
	}
}

// Role retains the declaration order used to explain a grant.
type Role struct {
	Grants  []authz.Permission
	Parents []authz.Role
}

// Record uses the original JSON field order so legacy revisions round-trip.
type Record struct {
	Version int
	Actor   string
	Time    int64
	Roles   map[authz.Role]Role
	Members map[string][]authz.Role
}

// Kind identifies the underlying relationship table.
type Kind int

const (
	// RoleName registers a role even when it has no permissions.
	RoleName Kind = iota
	// PermissionName records a permission referenced by any role.
	PermissionName
	// Grant links a role to a permission.
	Grant
	// ParentRole links a child role to a parent.
	ParentRole
	// Assignment links a subject to a role.
	Assignment
)

// Fact identifies one versioned row independent of its position.
type Fact struct {
	Kind          Kind
	Owner, Target string
}

// Diff closes obsolete rows and opens new ones, including changes in priority.
func Diff(before, after Record) (map[Fact]int, map[Fact]int) {
	prev, next := facts(before), facts(after)
	for f, pos := range prev {
		if i, ok := next[f]; ok && i == pos {
			delete(prev, f)
			delete(next, f)
		}
	}
	return prev, next
}

// facts retains declaration order because it breaks ties between equal-length grant paths.
func facts(rec Record) map[Fact]int {
	out := make(map[Fact]int)
	for name, def := range rec.Roles {
		out[Fact{RoleName, string(name), ""}] = 0
		for i, p := range def.Grants {
			out[Fact{PermissionName, string(p), ""}] = 0
			out[Fact{Grant, string(name), string(p)}] = i
		}
		for i, p := range def.Parents {
			out[Fact{ParentRole, string(name), string(p)}] = i
		}
	}
	for subject, roles := range rec.Members {
		for i, r := range roles {
			out[Fact{Assignment, subject, string(r)}] = i
		}
	}
	return out
}
