package rbac

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/goforj/authz"
)

// script emulates one connection with injectable failures at each SQL boundary.
type script struct {
	driver.Conn
	fail               string
	head               int64
	legacy             []driver.Value
	actor              string
	missing, orphan    bool
	noParents          bool
	commits, rollbacks int
	reads              []string
	subjects           []string
}

var outage = errors.New("offline")

// Connect shares scripted state across sequential operations.
func (s *script) Connect(context.Context) (driver.Conn, error) { return s, nil }

// Driver is unused by the connector pool.
func (s *script) Driver() driver.Driver { return nil }

// Close leaves test assertions available.
func (s *script) Close() error { return nil }

// Begin models a pool failure before a revision is claimed.
func (s *script) Begin() (driver.Tx, error) {
	if s.fail == "begin" {
		return nil, outage
	}
	return s, nil
}

// Commit records the transaction boundary.
func (s *script) Commit() error {
	s.commits++
	if s.fail == "commit" {
		s.head++
		return outage
	}
	return nil
}

// Rollback counts discarded edits.
func (s *script) Rollback() error { s.rollbacks++; return nil }

// ExecContext faults individual steps of the migration or transaction.
func (s *script) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	if s.fail != "" && strings.Contains(q, s.fail) {
		return nil, outage
	}
	switch s.fail {
	case "skipped":
		return driver.RowsAffected(0), nil
	case "overlap":
		return driver.RowsAffected(2), nil
	case "unavailable":
		return driver.ResultNoRows, nil
	}
	return driver.RowsAffected(1), nil
}

// QueryContext returns a graph and optional legacy record for a single scope.
func (s *script) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if s.fail != "" && strings.Contains(q, s.fail) {
		return nil, outage
	}
	if strings.Contains(q, "FROM authz_subject_roles") {
		s.reads = append(s.reads, q)
		for _, arg := range args[3:] {
			s.subjects = append(s.subjects, arg.Value.(string))
		}
	}
	switch {
	case strings.Contains(q, "LEFT JOIN"):
		values := s.legacy
		s.legacy = nil
		return &row{3, values}, nil
	case strings.Contains(q, "MAX("):
		return &row{1, []driver.Value{s.head}}, nil
	case strings.Contains(q, "SELECT actor"):
		if s.missing {
			return &row{2, nil}, nil
		}
		return &row{2, []driver.Value{s.actor, int64(123)}}, nil
	case strings.Contains(q, "authz_roles"):
		if s.orphan {
			return &row{2, nil}, nil
		}
		if s.fail == "scan" {
			return &row{2, []driver.Value{nil, ""}}, nil
		}
		return &row{2, []driver.Value{"editor", ""}}, nil
	case strings.Contains(q, "role_permissions"):
		return &row{2, []driver.Value{"editor", "read"}}, nil
	case strings.Contains(q, "role_inheritance"):
		if s.noParents {
			return &row{2, nil}, nil
		}
		return &row{2, []driver.Value{"editor", "viewer"}}, nil
	default:
		return &row{2, []driver.Value{"alice", "editor"}}, nil
	}
}

type row struct {
	count  int
	values []driver.Value
}

// Columns supplies the expected scan width.
func (r *row) Columns() []string { return make([]string, r.count) }

// Close releases the synthetic cursor.
func (r *row) Close() error { return nil }

// Next emits at most one row.
func (r *row) Next(dst []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(dst, r.values)
	r.values = nil
	return nil
}

// TestSQL verifies binding, prefix safety, row assembly and failure propagation.
func TestSQL(t *testing.T) {
	ctx := context.Background()
	fake := &script{actor: "pat", head: 1}
	db := sql.OpenDB(fake)
	defer db.Close()
	if _, err := NewSQL(db, "unknown"); err == nil {
		t.Fatal("dialect")
	}
	for _, p := range []string{"", "a.b", "a;", "0table", "A", strings.Repeat("a", 41)} {
		if _, err := NewSQLWithPrefix(db, SQLite, p); err != ErrInvalid {
			t.Fatal(p)
		}
	}
	for _, dialect := range []Dialect{SQLite, MySQL, Postgres} {
		s, err := NewSQL(db, dialect)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if got := s.cacheScope("north"); got != "north" {
			t.Fatal("SQL cache scope changed", got)
		}
		d := s.backend.(*database)
		if strings.Contains(d.bind("?,?,?,?,?"), "$5") != (dialect == Postgres) {
			t.Fatal("binding")
		}
		n, rec, err := d.load(ctx, "north", 0, membership{Subject: "alice"})
		if err != nil || n != 1 || rec.Roles["editor"].Grants[0] != "read" || rec.Roles["editor"].Parents[0] != "viewer" || rec.Members["alice"][0] != "editor" {
			t.Fatal(rec, err)
		}
		if err = d.append(ctx, "north", 2, rec, rec); err != nil {
			t.Fatal(err)
		}
		if err = d.append(ctx, "north", 2, record{}, rec); err != nil {
			t.Fatal(err)
		}
		if err = d.append(ctx, "north", 2, rec, record{}); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := NewSQL(db, SQLite)
	d := s.backend.(*database)
	for _, step := range []string{"MAX(", "SELECT actor", "FROM authz_roles", "scan"} {
		fake.fail = step
		if _, err := s.Read(ctx, "north"); err == nil {
			t.Fatal(step)
		}
	}
	fake.fail = ""
	fake.orphan = true
	if _, err := s.Read(ctx, "north"); err != ErrInvalid {
		t.Fatal(err)
	}
	fake.orphan = false
	fake.actor = ""
	if _, err := s.Read(ctx, "north"); err != ErrInvalid {
		t.Fatal(err)
	}
	fake.actor = "pat"
	fake.missing = true
	if _, err := s.At(ctx, "north", 1); err != ErrNotFound {
		t.Fatal(err)
	}
	fake.missing = false
	rec := record{Roles: map[authz.Role]role{"a": {}}}
	for _, step := range []string{"begin", "INSERT INTO authz_revisions", "INSERT INTO authz_audit_log", "UPDATE", "INSERT INTO authz_roles"} {
		fake.fail = step
		if err := d.append(ctx, "north", 2, record{Roles: map[authz.Role]role{"b": {}}}, rec); err != outage {
			t.Fatal(step, err)
		}
	}
	if fake.rollbacks != 4 {
		t.Fatal(fake.rollbacks)
	}
	fake.fail = "INSERT INTO authz_revisions"
	if err := d.append(ctx, "north", 1, record{}, rec); err != authz.ErrConflict {
		t.Fatal(err)
	}
}

// TestBackfill rejects damaged history and never publishes a failed import.
func TestBackfill(t *testing.T) {
	ctx := context.Background()
	fake := &script{actor: "pat"}
	db := sql.OpenDB(fake)
	defer db.Close()
	s, _ := NewSQL(db, SQLite)
	good := `{"Version":1,"Actor":"a","Time":1,"Roles":{},"Members":{}}`
	for _, tc := range []struct {
		fail, scope, raw string
		n                int64
	}{
		{"CREATE TABLE", "a", good, 1}, {"LEFT JOIN", "a", good, 1}, {"", " ", good, 1}, {"", "a", "{", 1},
		{"", "a", `{"Version":1,"Actor":"a","Time":1,"Roles":{},"Members":{"x":["r"]}}`, 1},
		{"SELECT actor", "a", good, 2}, {"INSERT INTO authz_audit_log", "a", good, 1},
	} {
		fake.fail = tc.fail
		fake.legacy = []driver.Value{tc.scope, tc.n, []byte(tc.raw)}
		if err := s.Migrate(ctx); err == nil {
			t.Fatal(tc)
		}
	}
	fake.fail = ""
	fake.legacy = []driver.Value{"north", int64(2), []byte(good)}
	if err := s.Migrate(ctx); err != nil || fake.commits != 1 {
		t.Fatal(err, fake.commits)
	}
}

// TestGraphOnlyRead ensures catalog changes can skip assignment rows while
// deletion and public views still consult them before returning a result.
func TestGraphOnlyRead(t *testing.T) {
	ctx := context.Background()
	fake := &script{actor: "pat", head: 1, fail: "FROM authz_subject_roles"}
	db := sql.OpenDB(fake)
	defer db.Close()
	store, err := NewSQL(db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	d := store.backend.(*database)
	if _, rec, err := d.load(ctx, "north", 0, membership{}); err != nil || len(rec.Roles) == 0 || len(rec.Members) != 0 {
		t.Fatal(rec, err)
	}
	if err := store.Scope("north").As("pat").DeleteRole(ctx, "editor"); err != outage {
		t.Fatal(err)
	}
	if _, err = store.Read(ctx, "north"); err != outage {
		t.Fatal(err)
	}
	if _, err = store.At(ctx, "north", 1); err != outage {
		t.Fatal(err)
	}
}

// TestCommitFailure keeps an ambiguous acknowledgement distinct from a lost revision race.
func TestCommitFailure(t *testing.T) {
	fake := &script{fail: "commit"}
	db := sql.OpenDB(fake)
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := NewSQL(db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = store.Apply(ctx, "north", "pat", 0, Create("viewer")); err != outage || fake.head != 1 {
		t.Fatal("commit", err)
	}
	fake.fail = "INSERT INTO authz_revisions"
	if err = store.backend.append(ctx, "north", 1, record{}, record{}); err != authz.ErrConflict {
		t.Fatal("claim", err)
	}
}

// TestWriteCount requires evidence of exactly one changed row before commit.
func TestWriteCount(t *testing.T) {
	for _, step := range []string{"skipped", "overlap", "unavailable"} {
		t.Run(step, func(t *testing.T) {
			fake := &script{fail: step}
			db := sql.OpenDB(fake)
			defer db.Close()
			store, err := NewSQL(db, SQLite)
			if err != nil {
				t.Fatal(err)
			}
			_, err = store.Apply(context.Background(), "north", "pat", 0, Create("viewer"))
			if err == nil || fake.commits != 0 || fake.rollbacks != 1 {
				t.Fatal(err, fake.commits, fake.rollbacks)
			}
		})
	}
}

// TestBatchRead checks the bound arguments and read count for a repeated
// subject. Input order still determines the order in which changes apply.
func TestBatchRead(t *testing.T) {
	fake := &script{actor: "owner", head: 3}
	db := sql.OpenDB(fake)
	defer db.Close()
	store, err := NewSQL(db, Postgres)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := affectedMembers([]Change{Assign("bob", "editor"), Remove("ann", "editor"), Assign("ann", "editor"), Assign("bob", "reader")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.backend.load(t.Context(), "north", 3, filter); err != nil {
		t.Fatal(err)
	}
	if len(fake.reads) != 1 || !strings.Contains(fake.reads[0], "subject_key IN ($4,$5)") || !slices.Equal(fake.subjects, []string{"ann", "bob"}) {
		t.Fatal("expected one parameterized read per unique set", fake.reads, fake.subjects)
	}
	fake.fail = "FROM authz_subject_roles"
	if err := store.Scope("north").As("owner").Apply(t.Context(), 3, Remove("ann", "editor"), Assign("bob", "editor")); err != outage || fake.commits != 0 {
		t.Fatal("missing assignment data reached a write", err, fake.commits)
	}
}

// TestSQLGraphReuse checks the scope revision and subject independently of the compiled catalog.
func TestSQLGraphReuse(t *testing.T) {
	ctx := t.Context()
	fake := &script{actor: "pat", head: 1, noParents: true}
	db := sql.OpenDB(fake)
	defer db.Close()
	store, err := NewSQL(db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		member, err := store.Lookup(ctx, "north", "alice")
		if err != nil || member.Revision != 1 || !member.Grants.Can("read") {
			t.Fatal(member, err)
		}
		fake.fail = "FROM authz_roles"
	}
	if !slices.Equal(fake.subjects, []string{"alice", "alice"}) {
		t.Fatal(fake.subjects)
	}
	for _, query := range []string{"MAX(", "FROM authz_subject_roles"} {
		fake.fail = query
		if _, err := store.Grants(ctx, "north", "alice"); !errors.Is(err, outage) {
			t.Fatal(query, err)
		}
	}
	fake.fail = "FROM authz_roles"
	if _, err := store.Grants(ctx, "south", "alice"); !errors.Is(err, outage) {
		t.Fatal("reused a different tenant's graph", err)
	}
	fake.head++
	if _, err := store.Grants(ctx, "north", "alice"); !errors.Is(err, outage) {
		t.Fatal("reused a previous revision", err)
	}
}
