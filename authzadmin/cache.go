package authzadmin

import (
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
	directory, err := authzcache.New(cache, namespace, ttl)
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
	grants, err := s.cachedGrants(ctx, directory, scope, subject)
	// A cache driver can finish after cancellation, and a waiting caller can
	// observe both the shared result and its cancellation at the same time.
	if err == nil && ctx.Err() != nil {
		return authz.Grants{}, ctx.Err()
	}
	return grants, err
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
	pending := &fill{done: make(chan struct{})}
	active, loaded := s.fills.LoadOrStore(key, pending)
	if loaded {
		other := active.(*fill)
		select {
		case <-ctx.Done():
			return authz.Grants{}, ctx.Err()
		case <-other.done:
			return other.grants, other.err
		}
	}
	defer s.fills.Delete(key)
	defer close(pending.done)
	pending.grants, pending.err = s.fill(ctx, key)
	return pending.grants, pending.err
}

type fillKey struct {
	directory      *authzcache.Directory
	scope, subject string
	revision       uint64
}

type fill struct {
	done   chan struct{}
	grants authz.Grants
	err    error
}

// fill rechecks the cache in case another request completed between the miss and registration.
func (s *Store) fill(ctx context.Context, key fillKey) (authz.Grants, error) {
	directory, scope, subject, rev := key.directory, key.scope, key.subject, key.revision
	cacheScope := s.cacheScope(scope)
	grants, err := directory.Grants(ctx, cacheScope, subject, rev)
	if err != authzcache.ErrMiss {
		return grants, err
	}
	view, err := s.read(ctx, scope, rev, membership{subject: subject})
	if err != nil {
		return authz.Grants{}, err
	}
	grants = view.Grants(subject)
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

// Grants resolves one subject without fetching other members from SQL.
// WithCache enables revision checks and cache fills as described by CachedGrants.
// Cache failures return an error and no grants.
func (s *Store) Grants(ctx context.Context, scope, subject string) (authz.Grants, error) {
	if s.directory != nil {
		return s.CachedGrants(ctx, s.directory, scope, subject)
	}
	if !valid(subject) {
		return authz.Grants{}, ErrInvalid
	}
	v, err := s.read(ctx, scope, 0, membership{subject: subject})
	if err != nil {
		return authz.Grants{}, err
	}
	return v.Grants(subject), nil
}
