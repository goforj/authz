package rbac

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
)

// WithCache returns a copy that uses the supplied cache for Grants. Both stores
// share the same history. The original store keeps its own cache configuration.
// Configure once at startup with a unique namespace per database and table prefix.
// The caller owns the cache. Rotate the namespace after restoring a backup.
func (s *Store) WithCache(cache authzcache.Store, namespace string, ttl time.Duration) (*Store, error) {
	if s.local != nil {
		return nil, ErrInvalid
	}
	if d, ok := s.backend.(adapter); ok && !d.Cacheable() {
		return nil, ErrInvalid
	}
	directory, err := authzcache.New(grantSlots{cache, grantPrefix(namespace)}, namespace, ttl)
	if err != nil {
		return nil, err
	}
	cached := *s
	cached.directory = directory
	return &cached, nil
}

// cacheScope isolates independent memory histories, even after a restart with
// the same Redis namespace. Hashing keeps a 256-byte scope within the key limit.
// SQL replicas use the original scope so existing shared entries stay readable.
func (s *Store) cacheScope(scope string) string {
	if m, ok := s.backend.(*memory); ok {
		digest := sha256.Sum256([]byte(m.instance + "\x00" + scope))
		return hex.EncodeToString(digest[:])
	}
	return scope
}

// CachedGrants reads the authoritative scope revision before consulting the
// directory. Memory stores isolate their entries by instance. Give each SQL
// database and table prefix a distinct namespace and rotate it on restore.
// Only an exact authzcache.ErrMiss triggers a fill. Wrapped or joined failures
// propagate without falling back to an older revision.
func (s *Store) CachedGrants(ctx context.Context, directory *authzcache.Directory, scope, subject string) (authz.Grants, error) {
	if d, ok := s.backend.(adapter); ok && !d.Cacheable() {
		return authz.Grants{}, ErrInvalid
	}
	grants, err := s.cachedGrants(ctx, directory, scope, subject)
	return checkedGrants(ctx, grants, err)
}

// cachedGrants shares a fill without letting one waiter's context control the other callers.
func (s *Store) cachedGrants(ctx context.Context, directory *authzcache.Directory, scope, subject string) (authz.Grants, error) {
	if !valid(scope) || !valid(subject) {
		return authz.Grants{}, ErrInvalid
	}
	rev, err := s.backend.head(ctx, scope)
	if err != nil || rev == 0 {
		return authz.Grants{}, err
	}
	grants, err := directory.Grants(ctx, s.cacheScope(scope), subject, rev)
	if err != authzcache.ErrMiss {
		return grants, err
	}
	key := fillKey{directory, scope, subject, rev}
	return s.fills.load(ctx, key, func() (authz.Grants, error) {
		return s.fill(ctx, key)
	})
}

type fillKey struct {
	directory      *authzcache.Directory
	scope, subject string
	revision       uint64
}

// fill rechecks the cache in case another request completed between the miss and registration.
func (s *Store) fill(ctx context.Context, key fillKey) (authz.Grants, error) {
	directory, scope, subject, rev := key.directory, key.scope, key.subject, key.revision
	cacheScope := s.cacheScope(scope)
	grants, err := directory.Grants(ctx, cacheScope, subject, rev)
	if err != authzcache.ErrMiss {
		return grants, err
	}
	grants, err = s.resolve(ctx, scope, subject, rev)
	if err != nil {
		return authz.Grants{}, err
	}
	if err := directory.PutGrants(ctx, cacheScope, subject, rev, grants); err != nil {
		return authz.Grants{}, err
	}
	return grants, nil
}

// head reads the memory revision without decoding a snapshot.
func (m *memory) head(ctx context.Context, scope string) (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return uint64(len(m.log[scope])), ctx.Err()
}

// Grants resolves one subject. NewCached selects the loading and freshness rules.
// Without bulk loading, SQL and ORM read only the requested assignments.
// WithCache enables revision checks and cache fills as described by CachedGrants.
// Cache failures return an error and no grants.
func (s *Store) Grants(ctx context.Context, scope, subject string) (authz.Grants, error) {
	if s.local != nil {
		member, err := s.lookup(ctx, scope, subject)
		return member.Grants, err
	}
	if s.directory != nil {
		return s.CachedGrants(ctx, s.directory, scope, subject)
	}
	if !valid(scope) || !valid(subject) {
		return authz.Grants{}, ErrInvalid
	}
	grants, err := s.resolve(ctx, scope, subject, 0)
	return checkedGrants(ctx, grants, err)
}

// checkedGrants discards a successful lookup when the last query or shared fill
// completed after the caller canceled. Preserve a driver's own failure.
func checkedGrants(ctx context.Context, grants authz.Grants, err error) (authz.Grants, error) {
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return authz.Grants{}, err
	}
	return grants, nil
}

// resolve reuses only a graph from the exact authoritative revision.
func (s *Store) resolve(ctx context.Context, scope, subject string, rev uint64) (authz.Grants, error) {
	// The memory history is immutable. Reuse its validated view only while
	// the log still points to that committed revision.
	if m, ok := s.backend.(*memory); ok {
		m.mu.RLock()
		latest, exists := m.latest[scope]
		log := m.log[scope]
		m.mu.RUnlock()
		if exists && latest.revision == uint64(len(log)) && len(log[latest.revision-1]) != 0 && (rev == 0 || rev == latest.revision) {
			if err := ctx.Err(); err != nil {
				return authz.Grants{}, err
			}
			return latest.Grants(subject), nil
		}
	}
	if s.graphs != nil {
		return s.graphs.grants(ctx, s, scope, subject, rev)
	}
	v, err := s.read(ctx, scope, rev, membership{subject: subject})
	if err != nil {
		return authz.Grants{}, err
	}
	return v.Grants(subject), nil
}

// grantSlots caps the shared grant cache at 65536 entries per namespace.
// The full revisioned key travels with each payload. Even a delayed writer
// displacing a newer value can only cause another miss.
type grantSlots struct {
	authzcache.Store
	prefix string
}

// grantPrefix keeps the cache namespace constant across the lifetime of the handle.
func grantPrefix(namespace string) string {
	digest := sha256.Sum256([]byte(namespace))
	return "authz:slots:v1:" + hex.EncodeToString(digest[:]) + ":"
}

// slot distributes all subjects and revisions across a fixed key space.
func (s grantSlots) slot(key string) string {
	digest := sha256.Sum256([]byte(key))
	return s.prefix + hex.EncodeToString(digest[:2])
}

// Get distinguishes eviction from a trusted cache failure.
func (s grantSlots) Get(ctx context.Context, key string) ([]byte, bool, error) {
	value, ok, err := s.Store.Get(ctx, s.slot(key))
	if err != nil || !ok {
		return nil, false, err
	}
	payload, match := bytes.CutPrefix(value, []byte(key+"\x00"))
	if !match {
		return nil, false, nil
	}
	return payload, true, nil
}

// Set publishes the key and its payload in one cache operation.
func (s grantSlots) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	return s.Store.Set(ctx, s.slot(key), append([]byte(key+"\x00"), value...), ttl)
}
