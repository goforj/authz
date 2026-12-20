// Package authzcache stores scoped membership and catalog data in a trusted
// GoForj cache store. A miss is an error, never a grant. There is no local fallback.
package authzcache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/goforj/authz"
)

// Store is the subset implemented by GoForj's memory and Redis stores.
type Store interface {
	Get(context.Context, string) ([]byte, bool, error)
	Set(context.Context, string, []byte, time.Duration) error
	Delete(context.Context, string) error
}

// ErrMiss indicates absent or expired data. Reload it from an authoritative source or fail closed.
var ErrMiss = errors.New("authzcache: entry missing")

// Directory borrows a store and never closes it. Writers must coordinate externally.
// Catalog and membership are separate keys and are not updated transactionally.
type Directory struct {
	store     Store
	namespace string
	ttl       time.Duration
}

// New isolates an application namespace and requires a positive expiry.
func New(store Store, namespace string, ttl time.Duration) (*Directory, error) {
	if !valid(namespace) || ttl <= 0 {
		return nil, errors.New("authzcache: invalid namespace or expiry")
	}
	return &Directory{store, namespace, ttl}, nil
}

const maxKeyBytes = 256

// valid prevents lossy JSON encoding and ambiguous scope names.
func valid(s string) bool {
	return s != "" && len(s) <= maxKeyBytes && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

// key uses unambiguous fields and fixed length keys across cache drivers.
func (d *Directory) key(scope, subject string) (string, error) {
	if !valid(scope) || !valid(subject) {
		return "", errors.New("authzcache: invalid scope or subject")
	}
	// Keep the original key format without allocating intermediate strings.
	buf := make([]byte, 0, 3*maxKeyBytes+2)
	buf = append(buf, d.namespace...)
	buf = append(buf, 0)
	buf = append(buf, scope...)
	buf = append(buf, 0)
	buf = append(buf, subject...)
	sum := sha256.Sum256(buf)
	const prefix = "authz:v1:"
	var key [len(prefix) + 2*sha256.Size]byte
	copy(key[:], prefix)
	hex.Encode(key[len(prefix):], sum[:])
	return string(key[:]), nil
}

// PutRoles replaces all assignments for this subject in one scope.
// An empty list records an explicitly unprivileged member.
func (d *Directory) PutRoles(ctx context.Context, scope, subject string, roles []authz.Role) error {
	if !validRoles(roles) {
		return errors.New("authzcache: invalid roles")
	}
	return d.put(ctx, scope, subject, "", roles)
}

// validRoles bounds decoded membership before it reaches application code.
func validRoles(roles []authz.Role) bool {
	if len(roles) > 16384 {
		return false
	}
	for _, r := range roles {
		if !valid(string(r)) {
			return false
		}
	}
	return true
}

// Roles resolves membership in a single read. Do not reuse the result across requests.
func (d *Directory) Roles(ctx context.Context, scope, subject string) ([]authz.Role, error) {
	var roles []authz.Role
	if err := d.get(ctx, scope, subject, "", &roles); err != nil {
		return nil, err
	}
	if !validRoles(roles) {
		return nil, errors.New("authzcache: corrupt roles")
	}
	return roles, nil
}

// Forget invalidates a subject's cached membership in one scope.
func (d *Directory) Forget(ctx context.Context, scope, subject string) error {
	k, err := d.key(scope, subject)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return d.store.Delete(ctx, k)
}

// PutCatalog replaces the role definitions for a scope without changing assignments.
func (d *Directory) PutCatalog(ctx context.Context, scope string, c authz.Catalog) error {
	if _, err := authz.New(c); err != nil {
		return err
	}
	return d.put(ctx, scope, "catalog", ":catalog", c)
}

// Catalog reads and compiles the current catalog once for a batch of checks.
// For static definitions, keep an authz.Access in the application instead.
func (d *Directory) Catalog(ctx context.Context, scope string) (*authz.Snapshot, error) {
	var c authz.Catalog
	if err := d.get(ctx, scope, "catalog", ":catalog", &c); err != nil {
		return nil, err
	}
	a, err := authz.New(c)
	if err != nil {
		return nil, err
	}
	snapshot := a.Snapshot()
	return &snapshot, nil
}

// PutGrants stores effective permissions for one subject at an authoritative revision.
// Change the revision whenever a relevant assignment or definition changes. Never
// reuse a revision for different grants or accept it from an untrusted client.
func (d *Directory) PutGrants(ctx context.Context, scope, subject string, revision uint64, grants authz.Grants) error {
	if revision == 0 {
		return errRevision
	}
	return d.put(ctx, scope, subject, ":grants:"+strconv.FormatUint(revision, 10), grants.Permissions())
}

// Grants reads exactly one revision and never falls back to an older entry.
// Supply the current version from the same authority that owns membership.
// A cached empty set is a successful read. A missing version returns ErrMiss.
func (d *Directory) Grants(ctx context.Context, scope, subject string, revision uint64) (authz.Grants, error) {
	if revision == 0 {
		return authz.Grants{}, errRevision
	}
	var keys []authz.Permission
	if err := d.get(ctx, scope, subject, ":grants:"+strconv.FormatUint(revision, 10), &keys); err != nil {
		return authz.Grants{}, err
	}
	return authz.NewGrants(keys...)
}

var errRevision = errors.New("authzcache: revision must be positive")

const maxBytes = 4 << 20

// put uses separate key spaces for catalogs and assignments, even for a member named catalog.
func (d *Directory) put(ctx context.Context, scope, subject, suffix string, value any) error {
	k, err := d.key(scope, subject)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	k += suffix
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxBytes {
		return errors.New("authzcache: cannot encode entry within 4 MiB")
	}
	return d.store.Set(ctx, k, data, d.ttl)
}

// get accepts only canonical values produced by put, rejecting ambiguous object keys.
func (d *Directory) get(ctx context.Context, scope, subject, suffix string, target any) error {
	k, err := d.key(scope, subject)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	k += suffix
	data, ok, err := d.store.Get(ctx, k)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ok {
		return ErrMiss
	}
	if len(data) > maxBytes || json.Unmarshal(data, target) != nil {
		return errors.New("authzcache: invalid entry")
	}
	canonical, _ := json.Marshal(target)
	if !bytes.Equal(data, canonical) {
		return errors.New("authzcache: noncanonical entry")
	}
	return nil
}
