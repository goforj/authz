package rbac

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/rbac/internal/driver"
)

// LoadMode selects how much membership data a cached store reads.
type LoadMode uint8

const (
	// PerUser loads one subject on demand and shares each scope's role graph.
	PerUser LoadMode = iota
	// PerScope loads every assignment in a scope on its first lookup.
	PerScope
	// OnStartup loads all assignments for the configured scopes before returning.
	OnStartup
)

// CacheConfig controls when a store reads memberships and checks for outside writes.
// The default loads one user at a time and verifies the primary revision on every lookup.
// Supply Store for [PerUser]. For bulk modes, leave MaxUsers and TTL at zero.
type CacheConfig struct {
	// Store holds PerUser assignments. Supply a GoForj memory store for
	// in-process reads. Bulk modes keep their own scope snapshots.
	Store authzcache.Store
	// Load defaults to PerUser. Bulk modes keep complete views in memory.
	Load LoadMode
	// Scopes lists 1 to 4,096 distinct scope keys for OnStartup. Leave it empty for other modes.
	Scopes []string
	// MaxUsers bounds PerUser entries across all scopes. Zero selects 65,536.
	MaxUsers int
	// TTL limits PerUser retention. Zero selects 15 minutes.
	TTL time.Duration
	// SingleWriter skips primary checks on warm lookups. Enable it only when
	// every edit goes through this store or its Scope.ExternalWrite callback.
	SingleWriter bool
}

// Member contains direct roles and their effective grants from one revision.
// The caller owns Roles. A role can be assigned without granting any permissions.
type Member struct {
	// Revision pins the definition and assignment together for a conditional edit.
	Revision uint64
	// Roles names the subject's direct assignments, including roles with no grants.
	Roles []authz.Role
	// Grants includes permissions inherited from other roles.
	Grants      authz.Grants
	definitions map[authz.Role]role
}

// Direct inspects a role in the scope before delegating it at this revision.
// The subject need not hold the role. Check Roles for actual assignments.
func (m Member) Direct(name authz.Role) ([]authz.Permission, []authz.Role, bool) {
	return direct(m.definitions, name)
}

const maxLocalScopes = 4096

// NewCached returns a store that writes through source and caches committed data.
// All loading modes preserve the source's storage and transaction behavior.
// Use the returned store for reads and writes. Borrowed transactions and
// request-specific ORM sessions are ineligible. Run migrations before OnStartup.
// Keep SingleWriter disabled when independent processes can change permissions.
//
// For the default [PerUser] mode, pass CacheConfig{Store: cache.NewMemoryStore(ctx)}
// with goforj.dev/cache. [PerScope] needs only Load. [OnStartup] also requires
// Scopes. Use the original uncached source for each configuration.
func NewCached(ctx context.Context, source *Store, cfg CacheConfig) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source.local != nil || source.directory != nil || cfg.Load > OnStartup || cfg.MaxUsers < 0 ||
		(cfg.Load != PerUser && (cfg.TTL != 0 || cfg.MaxUsers != 0)) ||
		(cfg.Load == OnStartup) != (len(cfg.Scopes) > 0) || len(cfg.Scopes) > maxLocalScopes {
		return nil, ErrInvalid
	}
	if d, ok := source.backend.(adapter); ok && !d.Cacheable() {
		return nil, ErrInvalid
	}
	local := &localCache{mode: cfg.Load, verify: !cfg.SingleWriter, scopes: make(map[string]*localScope), external: make(map[string]int)}
	if cfg.Load == PerUser {
		if cfg.Store == nil {
			return nil, ErrInvalid
		}
		if cfg.TTL == 0 {
			cfg.TTL = 15 * time.Minute
		}
		if cfg.MaxUsers == 0 {
			cfg.MaxUsers = 65536
		}
		bounded := &memberships{Store: cfg.Store, limit: cfg.MaxUsers}
		// Isolate independently published catalogs even when callers share a cache driver.
		d, err := authzcache.New(bounded, rand.Text(), cfg.TTL)
		if err != nil {
			return nil, err
		}
		local.directory = d
	}
	store := *source
	store.local = local
	for _, scope := range cfg.Scopes {
		if !valid(scope) || local.scopes[scope] != nil {
			return nil, ErrInvalid
		}
		entry := new(localScope)
		local.scopes[scope] = entry
		if err := entry.load(ctx, &store, scope, 0); err != nil {
			return nil, err
		}
	}
	return &store, nil
}

// Lookup resolves direct membership and effective permissions together. On
// uncached stores it reads the role graph and only this subject's assignments.
func (s *Store) Lookup(ctx context.Context, scope, subject string) (Member, error) {
	member, err := s.lookup(ctx, scope, subject)
	if s.local != nil && s.local.mode != PerUser {
		member.Roles = slices.Clone(member.Roles)
	}
	return member, err
}

// lookup lets Grants use immutable bulk assignments without exporting or copying them.
func (s *Store) lookup(ctx context.Context, scope, subject string) (Member, error) {
	if !valid(scope) || !valid(subject) {
		return Member{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Member{}, err
	}
	if s.local == nil {
		v, err := s.read(ctx, scope, 0, membership{subject: subject})
		if err != nil {
			return Member{}, err
		}
		return Member{v.revision, v.Roles(subject), v.Grants(subject), v.data.Roles}, nil
	}
	member, err := s.local.lookup(ctx, s, scope, subject)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return Member{}, err
	}
	return member, nil
}

type localCache struct {
	mode      LoadMode
	verify    bool
	directory *authzcache.Directory

	mu       sync.RWMutex
	scopes   map[string]*localScope
	external map[string]int
	order    []string
	victim   int
}

type localScope struct {
	checks  revisions
	current atomic.Pointer[localRevision]

	// mu protects publication and bulk maps. PerUser readers pin an
	// immutable graph and recheck its identity after reading the driver.
	mu    sync.RWMutex
	puts  map[string]int
	epoch uint64
	loads flights[uint64, struct{}]
	fills flights[memberKey, []authz.Role]
}

type localRevision struct {
	revision    uint64
	snapshot    authz.Snapshot
	definitions map[authz.Role]role
	members     map[string][]authz.Role
	namespace   string
}

type memberKey struct {
	revision *localRevision
	subject  string
}

// find avoids growing memory for inactive scopes when an administrator edits them.
func (c *localCache) find(scope string) *localScope {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.scopes[scope]
}

// acquire bounds the number of active graphs. Evicted readers retain only
// their own generation, so a delayed fill cannot revive a discarded assignment.
func (c *localCache) acquire(scope string) *localScope {
	if entry := c.find(scope); entry != nil || c.mode == OnStartup {
		return entry
	}
	return c.install(scope)
}

// install rechecks after taking the write lock so simultaneous requests share one scope.
func (c *localCache) install(scope string) *localScope {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry := c.scopes[scope]; entry != nil {
		return entry
	}
	if len(c.order) == maxLocalScopes {
		delete(c.scopes, c.order[c.victim])
		c.order[c.victim] = scope
		c.victim = (c.victim + 1) % maxLocalScopes
	} else {
		c.order = append(c.order, scope)
	}
	entry := new(localScope)
	c.scopes[scope] = entry
	return entry
}

// writing keeps overlapping external transactions on the primary until the last one completes.
func (c *localCache) writing(scope string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.external[scope] > 0
}

// ExternalWrite surrounds an application-owned transaction that can change this scope.
// Call it before starting the transaction and return only after commit or rollback.
// This process verifies revisions during the callback and reloads the scope afterward.
// Independent readers must leave SingleWriter disabled.
func (s Scope) ExternalWrite(write func() error) error {
	if !valid(s.key) || write == nil {
		return ErrInvalid
	}
	c := s.store.local
	if c == nil {
		return write()
	}
	c.mu.Lock()
	c.external[s.key]++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.external[s.key]--
		if c.external[s.key] == 0 {
			delete(c.external, s.key)
			if c.scopes[s.key] != nil {
				c.scopes[s.key] = new(localScope)
			}
		}
	}()
	return write()
}

// load shares one database read without tying a waiting caller's deadline to
// the loader. A publication during that read retires the result, even when
// the scope had no prior snapshot.
func (e *localScope) load(ctx context.Context, s *Store, scope string, minimum uint64) error {
	_, err := e.loads.load(ctx, minimum, func() (struct{}, error) {
		e.mu.RLock()
		current, epoch := e.current.Load(), e.epoch
		e.mu.RUnlock()
		if current != nil && current.revision >= minimum {
			return struct{}{}, nil
		}
		v, err := s.read(ctx, scope, minimum, membership{all: s.local.mode != PerUser})
		if err != nil {
			return struct{}{}, err
		}
		members := v.data.Members
		if s.local.mode == PerUser {
			members = nil
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if latest := e.current.Load(); e.epoch == epoch && (latest == nil || latest.revision < v.revision) {
			e.current.Store(&localRevision{v.revision, v.snapshot, v.data.Roles, members, rand.Text()})
		}
		return struct{}{}, nil
	})
	return err
}

// lookup pins one role graph and assignment generation for the whole decision.
func (c *localCache) lookup(ctx context.Context, s *Store, scope, subject string) (Member, error) {
	entry := c.acquire(scope)
	if entry == nil {
		return Member{}, ErrInvalid
	}
	var minimum uint64
	if c.verify || c.writing(scope) {
		previous := entry.current.Load()
		head, err := entry.checks.head(ctx, s.backend, scope)
		if err != nil {
			return Member{}, err
		}
		if previous != nil && head < previous.revision {
			return Member{}, ErrInvalid
		}
		minimum = head
	}
	for {
		current, roles, err := entry.cached(ctx, c, subject, minimum)
		if current == nil {
			if err := entry.load(ctx, s, scope, minimum); err != nil {
				return Member{}, err
			}
			continue
		}
		if err == authzcache.ErrMiss {
			key := memberKey{current, subject}
			roles, err = entry.fills.load(ctx, key, func() ([]authz.Role, error) {
				return entry.fill(ctx, s, scope, key)
			})
			if err == errChanged {
				continue
			}
			roles = slices.Clone(roles)
		}
		if err != nil {
			return Member{}, err
		}
		if err = current.snapshot.ValidateRoles(roles...); err != nil {
			return Member{}, err
		}
		return Member{current.revision, roles, current.snapshot.Grants(roles...), current.definitions}, nil
	}
}

// cached keeps slow drivers outside the publication lock. Another writer can
// replace a membership under the same key, so check the graph again after I/O.
func (e *localScope) cached(ctx context.Context, c *localCache, subject string, minimum uint64) (*localRevision, []authz.Role, error) {
	if c.mode != PerUser {
		e.mu.RLock()
		defer e.mu.RUnlock()
	}
	current := e.current.Load()
	if current == nil || current.revision < minimum {
		return nil, nil, nil
	}
	if c.mode != PerUser || current.revision == 0 {
		return current, current.members[subject], nil
	}
	roles, err := c.directory.Roles(ctx, current.namespace, subject)
	if err == nil && e.current.Load() != current {
		return nil, nil, nil
	}
	return current, roles, err
}

var errChanged = errors.New("rbac: membership changed during lookup")

// fill keeps database work outside the publication lock. A concurrent edit
// retires the fill before it can overwrite the committed membership.
func (e *localScope) fill(ctx context.Context, s *Store, scope string, key memberKey) ([]authz.Role, error) {
	current, roles, err := e.cached(ctx, s.local, key.subject, 0)
	if current != key.revision {
		return nil, errChanged
	}
	if err != authzcache.ErrMiss {
		return roles, err
	}
	roles, err = s.assignments(ctx, scope, key.revision.revision, key.subject)
	if err != nil {
		return nil, err
	}
	if err = key.revision.snapshot.ValidateRoles(roles...); err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.current.Load() != key.revision {
		e.mu.Unlock()
		return nil, errChanged
	}
	if e.puts == nil {
		e.puts = make(map[string]int)
	}
	e.puts[key.subject]++
	e.mu.Unlock()
	defer e.finishPut(key.subject)
	err = s.local.directory.PutRoles(ctx, key.revision.namespace, key.subject, roles)
	if err == nil && e.current.Load() != current {
		return nil, errChanged
	}
	return roles, err
}

// finishPut tracks only writes still in the driver. Several generations can
// be filling the same subject during an unrelated change to the scope.
func (e *localScope) finishPut(subject string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.puts[subject]--
	if e.puts[subject] == 0 {
		delete(e.puts, subject)
	}
}

// assignments skips a second catalog load once the scope is resident.
func (s *Store) assignments(ctx context.Context, scope string, n uint64, subject string) ([]authz.Role, error) {
	switch b := s.backend.(type) {
	case adapter:
		return b.Assignments(ctx, scope, n, subject)
	case *database:
		rec := record{Members: make(map[string][]authz.Role)}
		err := b.readRows(ctx, scope, n, subject, relations[driver.Assignment], rec)
		return rec.Members[subject], err
	default:
		m := b.(*memory)
		m.mu.RLock()
		current := m.latest[scope]
		m.mu.RUnlock()
		if current.revision == n {
			return current.Roles(subject), ctx.Err()
		}
		_, rec, err := s.backend.load(ctx, scope, n, membership{subject: subject})
		return rec.Members[subject], err
	}
}

// publish writes through active memberships after commit. Other requests
// can reload from the primary while a slow cache driver acknowledges the edit.
func (c *localCache) publish(ctx context.Context, scope string, next View, changes []Change, committed bool) {
	e := c.find(scope)
	if e == nil {
		return
	}
	pending, epoch := e.advance(c.mode, next, changes, committed)
	if pending == nil {
		return
	}
	for _, change := range changes {
		subject := change.members.subject
		if subject == "" {
			continue
		}
		_, err := c.directory.Roles(ctx, pending.namespace, subject)
		if err == authzcache.ErrMiss {
			continue
		}
		if err != nil || c.directory.PutRoles(ctx, pending.namespace, subject, next.data.Members[subject]) != nil {
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.epoch == epoch && e.current.Load() == nil {
		e.current.Store(pending)
	}
}

// advance publishes in-memory edits immediately. Gaps, uncertain commits or
// a pending fill for an edited member retire the namespace. A delayed write
// to that namespace can never supply assignments for the new revision.
func (e *localScope) advance(mode LoadMode, next View, changes []Change, committed bool) (*localRevision, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.epoch++
	old := e.current.Load()
	if old == nil || old.revision >= next.revision {
		return nil, 0
	}
	e.current.Store(nil)
	if !committed || old.revision+1 != next.revision {
		return nil, 0
	}
	var refresh bool
	for _, change := range changes {
		subject := change.members.subject
		if subject == "" {
			continue
		}
		if mode == PerUser {
			if e.puts[subject] != 0 {
				return nil, 0
			}
			refresh = true
			continue
		}
		if roles := next.data.Members[subject]; len(roles) == 0 {
			delete(old.members, subject)
		} else {
			old.members[subject] = roles
		}
	}
	current := &localRevision{next.revision, next.snapshot, next.data.Roles, old.members, old.namespace}
	if refresh {
		return current, e.epoch
	}
	e.current.Store(current)
	return nil, 0
}
