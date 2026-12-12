package authzadmin

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/goforj/authz"
)

// script supplies deterministic database failures and competing writes without a server.
type script struct {
	driver.Conn
	data      []byte
	fail      error
	duplicate bool
}

// Connect shares the test's scripted state across sequential calls.
func (s *script) Connect(context.Context) (driver.Conn, error) { return s, nil }

// Driver is unused by the connector-based test pool.
func (s *script) Driver() driver.Driver { return nil }

// Close leaves the test data available for assertions.
func (s *script) Close() error { return nil }

// ExecContext can simulate a competing insert before the caller receives an error.
func (s *script) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if strings.HasPrefix(q, "INSERT") && (s.fail == nil || s.duplicate) {
		s.data = args[2].Value.([]byte)
	}
	return driver.RowsAffected(1), s.fail
}

// QueryContext supplies the newest revision or an empty result.
func (s *script) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "MAX(") {
		return &row{fields: []string{"revision"}, values: []driver.Value{int64(1)}}, nil
	}
	r := &row{fields: []string{"revision", "payload"}}
	if s.data != nil {
		r.values = []driver.Value{int64(1), s.data}
	}
	return r, nil
}

type row struct {
	fields []string
	values []driver.Value
}

// Columns describes the result to database/sql.
func (r *row) Columns() []string { return r.fields }

// Close has no underlying cursor to release.
func (r *row) Close() error { return nil }

// Next emits at most one row per query.
func (r *row) Next(dst []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(dst, r.values)
	r.values = nil
	return nil
}

// TestSQL covers query binding and the difference between a competing writer and an outage.
func TestSQL(t *testing.T) {
	ctx := context.Background()
	fake := &script{}
	db := sql.OpenDB(fake)
	defer db.Close()
	if _, err := NewSQL(db, "unknown"); err == nil {
		t.Fatal("unknown dialect")
	}
	for _, dialect := range []Dialect{SQLite, MySQL, Postgres} {
		fake.data = nil
		fake.fail = nil
		fake.duplicate = false
		s, err := NewSQL(db, dialect)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		d := s.backend.(*database)
		if strings.Contains(d.bind("?,?,?"), "$3") != (dialect == Postgres) {
			t.Fatal("binding")
		}
		fake.fail = errors.New("unavailable")
		if _, err := s.Apply(ctx, "org", "actor", 0, Create("r")); err != fake.fail {
			t.Fatal(err)
		}
		fake.duplicate = true
		if _, err := s.Apply(ctx, "org", "actor", 0, Create("r")); err != authz.ErrConflict {
			t.Fatal(err)
		}
		fake.data = nil
		fake.fail = nil
		if _, err := s.Apply(ctx, "org", "actor", 0, Create("r")); err != nil {
			t.Fatal(err)
		}
		if n, err := d.head(ctx, "org"); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		if v, err := s.At(ctx, "org", 1); err != nil || v.Actor() != "actor" {
			t.Fatal(err)
		}
	}
}
