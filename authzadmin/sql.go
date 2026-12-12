package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/goforj/authz"
)

// Dialect selects SQL placeholders and binary column types.
type Dialect string

const (
	// SQLite targets SQLite 3.
	SQLite Dialect = "sqlite"
	// MySQL targets MySQL 8 with InnoDB.
	MySQL Dialect = "mysql"
	// Postgres targets PostgreSQL.
	Postgres Dialect = "postgres"
)

// NewSQL borrows a database pool without opening connections or creating tables.
// Run Store.Migrate explicitly or install the schema as an application migration.
func NewSQL(db *sql.DB, dialect Dialect) (*Store, error) {
	var column, blob, suffix string
	switch dialect {
	case SQLite:
		column, blob = "TEXT", "BLOB"
	case MySQL:
		column, blob, suffix = "VARBINARY(256)", "MEDIUMBLOB", " ENGINE=InnoDB"
	case Postgres:
		column, blob = "TEXT COLLATE \"C\"", "BYTEA"
	default:
		return nil, errors.New("authzadmin: unsupported dialect")
	}
	ddl := "CREATE TABLE IF NOT EXISTS authz_revisions (scope_key " + column + " NOT NULL, revision BIGINT NOT NULL, payload " + blob + " NOT NULL, PRIMARY KEY(scope_key,revision))" + suffix
	return &Store{&database{dialect, ddl, db}}, nil
}

type database struct {
	dialect Dialect
	ddl     string
	db      *sql.DB
}

// migrate is explicit so constructing a store does not require DDL privileges.
func (d *database) migrate(ctx context.Context) error {
	_, err := d.db.ExecContext(ctx, d.ddl)
	return err
}

// bind translates only the fixed statements in this package.
func (d *database) bind(q string) string {
	if d.dialect != Postgres {
		return q
	}
	for _, n := range []string{"$1", "$2", "$3"} {
		q = strings.Replace(q, "?", n, 1)
	}
	return q
}

// load uses the composite primary key for both point and latest revision reads.
func (d *database) load(ctx context.Context, scope string, n uint64) (uint64, []byte, error) {
	q := "SELECT revision,payload FROM authz_revisions WHERE scope_key=?"
	args := []any{scope}
	if n == 0 {
		q += " ORDER BY revision DESC LIMIT 1"
	} else {
		q += " AND revision=?"
		args = append(args, n)
	}
	var raw []byte
	var rev uint64
	err := d.db.QueryRowContext(ctx, d.bind(q), args...).Scan(&rev, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return rev, raw, err
}

// append makes the audit record and state one atomic insert. Concurrent writers
// compete for the same primary key. Never retry an ambiguous write automatically.
func (d *database) append(ctx context.Context, scope string, n uint64, raw []byte) error {
	_, err := d.db.ExecContext(ctx, d.bind("INSERT INTO authz_revisions (scope_key,revision,payload) VALUES (?,?,?)"), scope, n, raw)
	if err != nil {
		if actual, _, readErr := d.load(ctx, scope, n); readErr == nil && actual == n {
			return authz.ErrConflict
		}
	}
	return err
}
