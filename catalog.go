// Package authz checks application-defined roles and typed policies.
// A catalog grants permissions explicitly. Unknown roles contribute no grants.
package authz

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Permission names an operation. Keys are exact and case-sensitive.
type Permission string

// Role identifies a group of permissions within one catalog.
type Role string

const maxKeys = 16384

// Catalog defines the available permissions and the grants of each role.
// Do not mutate it during construction or replacement. Readers retain no input slices.
type Catalog struct {
	Permissions []Permission
	Roles       map[Role][]Permission
}

// ErrConflict indicates another writer published a revision first.
var ErrConflict = errors.New("authz: catalog revision conflict")

// Access publishes complete revisions atomically. It must not be copied after first use.
// Its zero value denies all requests and has revision zero.
type Access struct {
	writer  sync.Mutex
	current atomic.Pointer[Snapshot]
}

// Snapshot pins one immutable revision for a batch of related reads.
// Acquire a new snapshot for each operation that must observe revocations.
type Snapshot struct {
	revision uint64
	keys     []Permission
	index    map[Permission]int
	masks    map[Role][]uint64
	parents  map[Role][]Role
	direct   map[Role][]uint64
}

// New validates and compiles a catalog at revision one without I/O.
func New(c Catalog) (*Access, error) {
	s, err := compile(c, 1)
	if err != nil {
		return nil, err
	}
	return newAccess(s), nil
}

// newAccess publishes a fully compiled snapshot only after all validation succeeds.
func newAccess(s *Snapshot) *Access {
	a := new(Access)
	a.current.Store(s)
	return a
}

// Snapshot returns a consistent view even while another goroutine replaces grants.
func (a *Access) Snapshot() Snapshot {
	if s := a.current.Load(); s != nil {
		return *s
	}
	return Snapshot{}
}

// Revision returns a process-local version for optimistic edits.
func (s Snapshot) Revision() uint64 { return s.revision }

// Replace publishes c only if expected still matches. A failed edit leaves the reader unchanged.
func (a *Access) Replace(expected uint64, c Catalog) error {
	return a.replace(expected, func(revision uint64) (*Snapshot, error) { return compile(c, revision) })
}

// replace serializes editors across both declaration styles and publishes only a valid revision.
func (a *Access) replace(expected uint64, build func(uint64) (*Snapshot, error)) error {
	a.writer.Lock()
	defer a.writer.Unlock()
	old := a.current.Load()
	if old == nil || old.revision != expected {
		return ErrConflict
	}
	next, err := build(expected + 1)
	if err != nil {
		return err
	}
	a.current.Store(next)
	return nil
}

// Allows checks the latest revision against roles resolved by the caller.
func (a *Access) Allows(roles []Role, p Permission) bool { return a.Snapshot().Allows(roles, p) }

// Allows reports whether any known role grants p in this revision.
func (s Snapshot) Allows(roles []Role, p Permission) bool {
	i, ok := s.index[p]
	if !ok {
		return false
	}
	for _, r := range roles {
		if bits, ok := s.masks[r]; ok && hasBit(bits, i) {
			return true
		}
	}
	return false
}

// validKey rejects ambiguous names before they reach persistence or display.
func validKey(k string) bool {
	return len(k) > 0 && len(k) <= 256 && utf8.ValidString(k) && strings.TrimSpace(k) == k && strings.IndexFunc(k, unicode.IsControl) < 0
}

// compile bounds dense storage before allocating masks. Bit positions never cross revisions.
func compile(c Catalog, revision uint64) (*Snapshot, error) {
	if len(c.Permissions) > maxKeys || len(c.Roles) > maxKeys {
		return nil, errors.New("authz: catalog exceeds 16384 permissions or roles")
	}
	s := &Snapshot{revision: revision, keys: slices.Clone(c.Permissions), index: make(map[Permission]int, len(c.Permissions)), masks: make(map[Role][]uint64, len(c.Roles))}
	for i, p := range c.Permissions {
		if !validKey(string(p)) {
			return nil, fmt.Errorf("authz: invalid permission at index %d", i)
		}
		if _, exists := s.index[p]; exists {
			return nil, fmt.Errorf("authz: duplicate permission at index %d", i)
		}
		s.index[p] = i
	}
	for role, grants := range c.Roles {
		if !validKey(string(role)) {
			return nil, errors.New("authz: invalid role")
		}
		bits := make([]uint64, (len(c.Permissions)+63)/64)
		for _, p := range grants {
			i, ok := s.index[p]
			if !ok {
				return nil, fmt.Errorf("authz: role %q grants undeclared permission %q", role, p)
			}
			bits[i/64] |= uint64(1) << (i % 64)
		}
		s.masks[role] = bits
	}
	return s, nil
}
