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
	"github.com/goforj/authz/internal/identifier"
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
//
// An ineligible source or incompatible mode settings return [ErrInvalid].
// Check Store for PerUser, Scopes for OnStartup, and leave MaxUsers and
// TTL at zero in both bulk modes. No scope is loaded until all keys pass validation.
func NewCached(ctx context.Context, source *Store, cfg CacheConfig) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source.local != nil || source.directory != nil || !source.cacheable() {
		return nil, ErrInvalid
	}
	local, err := cfg.prepare()
	if err != nil {
		return nil, err
	}
	store := *source
	store.local = local
	for _, scope := range cfg.Scopes {
		if err := local.scopes[scope].load(ctx, &store, scope, 0); err != nil {
			return nil, err
		}
	}
	return &store, nil
}

// prepare checks every scope before OnStartup spends a database read on any of them.
func (cfg CacheConfig) prepare() (*localCache, error) {
	local := &localCache{
		mode:     cfg.Load,
		verify:   !cfg.SingleWriter,
		scopes:   make(map[string]*localScope),
		external: make(map[string]int),
	}
	if cfg.Load != PerUser && (cfg.TTL != 0 || cfg.MaxUsers != 0) {
		return nil, ErrInvalid
	}
	switch cfg.Load {
	case PerUser:
		if cfg.Store == nil || cfg.MaxUsers < 0 || len(cfg.Scopes) != 0 {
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
	case PerScope:
		if len(cfg.Scopes) != 0 {
			return nil, ErrInvalid
		}
	case OnStartup:
		if len(cfg.Scopes) == 0 || len(cfg.Scopes) > maxLocalScopes {
			return nil, ErrInvalid
		}
		for _, scope := range cfg.Scopes {
			if !identifier.Valid(scope) || local.scopes[scope] != nil {
				return nil, ErrInvalid
			}
			local.scopes[scope] = new(localScope)
		}
	default:
		return nil, ErrInvalid
	}
	return local, nil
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
	if !identifier.Valid(s.key) || write == nil {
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
		v, err := s.read(ctx, scope, minimum, membership{All: s.local.mode != PerUser})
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
		err := b.readRows(ctx, scope, n, []string{subject}, relations[driver.Assignment], rec)
		return rec.Members[subject], err
	default:
		if current := b.(*memory).current(scope, n); current != nil {
			return current.Roles(subject), ctx.Err()
		}
		_, rec, err := s.backend.load(ctx, scope, n, membership{Subject: subject})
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
	// A role transfer can remove and assign roles for the same member.
	// Publish only the final membership, once per warm subject.
	refreshed := make(map[string]bool)
	for _, change := range changes {
		subject := change.subject
		if subject == "" || refreshed[subject] {
			continue
		}
		refreshed[subject] = true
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
		subject := change.subject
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
