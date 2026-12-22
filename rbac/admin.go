// Package rbac manages revisioned role definitions and assignments for
// independently administered scopes. Start with [NewMemory] for an in-process
// store or [NewSQL] for a database. Wrap a committed store with [NewCached]
// to load active members on demand.
//
// Use [Store.Grants] for one member's permissions or [Store.Lookup] when
// the caller also needs direct roles and the revision. [Store.Read] loads
// every member in a scope for administration.
//
// The application authenticates the editor and authorizes each change
// against the revision passed to [Editor.Apply].
package rbac

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"hash/maphash"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/goforj/authz/internal/identifier"
	"github.com/goforj/authz/rbac/internal/driver"
)

// ErrNotFound indicates that the requested historical revision does not exist.
var ErrNotFound = errors.New("rbac: revision not found")

// ErrInvalid identifies malformed input or an invalid stored record.
var ErrInvalid = errors.New("rbac: invalid revision or change")

// ErrInUse prevents deletion of roles referenced by members or child roles.
var ErrInUse = errors.New("rbac: role still in use")

const maxBytes = 4 << 20

// Store publishes each scope's changes and audit metadata atomically.
// A store is safe for concurrent use. It borrows any database supplied by the caller.
type Store struct {
	local     *localCache
	backend   backend
	graphs    *graphs
	fills     *flights[fillKey, authz.Grants]
	directory *authzcache.Directory
}

// newStore shares in-flight cache reads even if a caller copies a Store value.
func newStore(b backend) *Store {
	return &Store{backend: b, fills: new(flights[fillKey, authz.Grants])}
}

type backend interface {
	migrate(context.Context) error
	head(context.Context, string) (uint64, error)
	load(context.Context, string, uint64, membership) (uint64, record, error)
	append(context.Context, string, uint64, record, record) error
}

type membership = driver.Membership
type role = driver.Role
type record driver.Record

// NewStore binds a first-party persistence driver to the common RBAC rules.
func NewStore(b driver.Backend) *Store {
	s := newStore(adapter{b})
	if b.Cacheable() {
		s.graphs = &graphs{seed: maphash.MakeSeed(), source: b}
	}
	return s
}

type adapter struct{ driver.Backend }

// migrate delegates schema preparation to the selected driver.
func (a adapter) migrate(ctx context.Context) error { return a.Migrate(ctx) }

// head returns the authoritative revision used to select cached grants.
func (a adapter) head(ctx context.Context, scope string) (uint64, error) { return a.Head(ctx, scope) }

// load keeps validation and role compilation in the common read path.
func (a adapter) load(ctx context.Context, scope string, n uint64, m membership) (uint64, record, error) {
	n, r, err := a.Load(ctx, scope, n, m)
	if err == nil && n != 0 && !identifier.Valid(r.Actor) {
		return 0, record{}, ErrInvalid
	}
	return n, record(r), err
}

// append gives the driver both revisions so it can persist only changed rows.
func (a adapter) append(ctx context.Context, scope string, n uint64, before, after record) error {
	return a.Append(ctx, scope, n, driver.Record(before), driver.Record(after))
}

// View pins a complete revision, including the role graph and member assignments.
type View struct {
	scope    string
	revision uint64
	data     record
	snapshot authz.Snapshot
}

// Revision is the durable version within this scope. Zero means no edits yet.
func (v View) Revision() uint64 { return v.revision }

// Actor is the trusted editor identifier supplied for this revision.
func (v View) Actor() string { return v.data.Actor }

// ChangedAt is the UTC time the writer prepared this revision. Use Revision for ordering.
func (v View) ChangedAt() time.Time { return time.UnixMilli(v.data.Time).UTC() }

// Roles returns an independent copy of the member's direct assignments.
func (v View) Roles(subject string) []authz.Role { return slices.Clone(v.data.Members[subject]) }

// Catalog returns a detached copy with permission keys sorted as in Permissions.
func (v View) Catalog() authz.Catalog {
	c := v.snapshot.Catalog()
	slices.Sort(c.Permissions)
	return c
}

// Direct returns a role's own permissions and parents without flattening inheritance.
func (v View) Direct(r authz.Role) ([]authz.Permission, []authz.Role, bool) {
	return direct(v.data.Roles, r)
}

// direct detaches role data so callers cannot change current grants through an editor.
func direct(definitions map[authz.Role]role, r authz.Role) ([]authz.Permission, []authz.Role, bool) {
	def, ok := definitions[r]
	return slices.Clone(def.Grants), slices.Clone(def.Parents), ok
}

// Grants resolves one subject against this revision without further storage reads.
func (v View) Grants(subject string) authz.Grants {
	return v.snapshot.Grants(v.data.Members[subject]...)
}

// Allows checks a member's permission without allocating a grant set.
func (v View) Allows(subject string, p authz.Permission) bool {
	return v.snapshot.Allows(v.data.Members[subject], p)
}

// Explain traces the member's grant through this revision's role graph.
func (v View) Explain(subject string, p authz.Permission) authz.Decision {
	d := v.snapshot.Explain(v.data.Members[subject], p)
	d.Revision = v.revision
	return d
}

// Migrate creates the SQL tables and imports legacy history. Memory stores need no setup.
func (s *Store) Migrate(ctx context.Context) error { return s.backend.migrate(ctx) }

// Read loads the latest view. A new scope starts empty at revision zero.
func (s *Store) Read(ctx context.Context, scope string) (View, error) {
	return s.read(ctx, scope, 0, membership{All: true})
}

// At retrieves a historical view for auditing. Never authorize current actions from history.
func (s *Store) At(ctx context.Context, scope string, revision uint64) (View, error) {
	if revision == 0 || revision > 1<<63-1 {
		return View{}, ErrNotFound
	}
	return s.read(ctx, scope, revision, membership{All: true})
}

// read rejects corrupt or noncanonical data before exposing any grants.
func (s *Store) read(ctx context.Context, scope string, revision uint64, members membership) (View, error) {
	if !identifier.Valid(scope) {
		return View{}, ErrInvalid
	}
	n, rec, err := s.backend.load(ctx, scope, revision, members)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return View{}, err
	}
	if n == 0 {
		if revision != 0 {
			return View{}, ErrNotFound
		}
		return View{scope: scope, data: record{Roles: map[authz.Role]role{}, Members: map[string][]authz.Role{}}}, nil
	}
	return rec.view(scope, n)
}

// decode validates legacy snapshots before importing them or serving memory reads.
func decode(raw []byte) (record, error) {
	var rec record
	if len(raw) > maxBytes || json.Unmarshal(raw, &rec) != nil || rec.Version != 1 || rec.Roles == nil || rec.Members == nil || !identifier.Valid(rec.Actor) {
		return record{}, ErrInvalid
	}
	canonical, _ := json.Marshal(rec)
	if !bytes.Equal(raw, canonical) {
		return record{}, ErrInvalid
	}
	return rec, nil
}

// view compiles the complete graph so a malformed or cyclic edit cannot be published.
func (rec record) view(scope string, revision uint64) (View, error) {
	defs := make([]authz.Definition, 0, len(rec.Roles))
	for name, d := range rec.Roles {
		defs = append(defs, name.Can(d.Grants...).Inherits(d.Parents...))
	}
	a, err := authz.NewRoles(defs...)
	if err != nil {
		return View{}, err
	}
	snap := a.Snapshot()
	for subject, roles := range rec.Members {
		if !identifier.Valid(subject) {
			return View{}, ErrInvalid
		}
		if err := snap.ValidateRoles(roles...); err != nil {
			return View{}, err
		}
	}
	return View{scope: scope, revision: revision, data: rec, snapshot: snap}, nil
}

// Apply atomically publishes a batch in order or returns authz.ErrConflict if expected
// is stale. Actor is attribution, not proof of authority. Reauthorize before retrying.
func (s *Store) Apply(ctx context.Context, scope, actor string, expected uint64, changes ...Change) (View, error) {
	if !identifier.Valid(actor) || len(changes) == 0 || expected >= 1<<63-1 {
		return View{}, ErrInvalid
	}
	old, err := s.Read(ctx, scope)
	if err != nil {
		return View{}, err
	}
	if old.revision != expected {
		return View{}, authz.ErrConflict
	}
	return s.publish(ctx, scope, actor, old, changes...)
}

// publish compares the edited state with the pinned input, then claims the next revision.
func (s *Store) publish(ctx context.Context, scope, actor string, old View, changes ...Change) (View, error) {
	if old.revision >= 1<<63-1 {
		return View{}, ErrInvalid
	}
	rec := old.data
	rec.Roles = maps.Clone(rec.Roles)
	rec.Members = maps.Clone(rec.Members)
	rec.Version = 1
	rec.Actor = actor
	rec.Time = time.Now().UnixMilli()
	for _, c := range changes {
		if c.apply == nil {
			return View{}, ErrInvalid
		}
		if err := c.apply(rec); err != nil {
			return View{}, err
		}
	}
	next, err := rec.view(scope, old.revision+1)
	if err != nil {
		return View{}, err
	}
	err = s.backend.append(ctx, scope, next.revision, old.data, rec)
	if s.local != nil {
		s.local.publish(ctx, scope, next, changes, err == nil)
	}
	if err != nil {
		return View{}, err
	}
	if m, ok := s.backend.(*memory); ok {
		m.remember(next)
	}
	return next, nil
}

type memory struct {
	instance string
	mu       sync.RWMutex
	log      map[string][][]byte
	latest   map[string]*View
}

// NewMemory starts an isolated store. Its history lasts until the store is discarded.
// Each instance has its own cache identity because revision numbers restart at one.
func NewMemory() *Store {
	return newStore(&memory{instance: rand.Text(), log: make(map[string][][]byte), latest: make(map[string]*View)})
}

// remember publishes a validated view only while the log still names it as
// the latest commit. Another writer may have advanced the scope in the meantime.
func (m *memory) remember(view View) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if uint64(len(m.log[view.scope])) == view.revision {
		m.latest[view.scope] = &view
	}
}

// current lends the immutable view to readers pinned to the latest revision.
// A historical read or a commit still being published must consult the log.
func (m *memory) current(scope string, revision uint64) *View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	view, log := m.latest[scope], m.log[scope]
	if view == nil || view.revision != uint64(len(log)) || (revision != 0 && view.revision != revision) || len(log[view.revision-1]) == 0 {
		return nil
	}
	return view
}

// migrate preserves cancellation behavior for applications using interchangeable stores.
func (m *memory) migrate(ctx context.Context) error { return ctx.Err() }

// load returns immutable bytes from a single committed revision.
func (m *memory) load(ctx context.Context, scope string, n uint64, _ membership) (uint64, record, error) {
	m.mu.RLock()
	log := m.log[scope]
	m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return 0, record{}, err
	}
	if n == 0 {
		n = uint64(len(log))
	}
	if n == 0 || n > uint64(len(log)) {
		return 0, record{}, nil
	}
	rec, err := decode(log[n-1])
	return n, rec, err
}

// append serializes the version check with the write, leaving old views intact.
func (m *memory) append(ctx context.Context, scope string, n uint64, _, next record) error {
	data, _ := json.Marshal(next)
	if len(data) > maxBytes {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if uint64(len(m.log[scope]))+1 != n {
		return authz.ErrConflict
	}
	m.log[scope] = append(m.log[scope], data)
	return nil
}
