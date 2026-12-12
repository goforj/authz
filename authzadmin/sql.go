package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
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

type database struct {
	dialect                   Dialect
	prefix, key, blob, suffix string
	db                        *sql.DB
}

var prefixPattern = regexp.MustCompile("^[a-z][a-z0-9_]{0,39}$")

// NewSQL borrows the caller's pool and uses the authz_ table prefix.
func NewSQL(db *sql.DB, dialect Dialect) (*Store, error) {
	return NewSQLWithPrefix(db, dialect, "authz_")
}

// NewSQLWithPrefix accepts a literal lowercase SQL identifier prefix up to 40 bytes.
// Call Migrate before serving requests. Each prefix needs a separate cache namespace.
func NewSQLWithPrefix(db *sql.DB, dialect Dialect, prefix string) (*Store, error) {
	if !prefixPattern.MatchString(prefix) {
		return nil, ErrInvalid
	}
	d := &database{dialect: dialect, prefix: prefix, db: db}
	switch dialect {
	case SQLite:
		d.key, d.blob = "TEXT", "BLOB"
	case MySQL:
		d.key, d.blob, d.suffix = "VARBINARY(256)", "MEDIUMBLOB", " ENGINE=InnoDB"
	case Postgres:
		d.key, d.blob = `TEXT COLLATE "C"`, "BYTEA"
	default:
		return nil, errors.New("authzadmin: unsupported dialect")
	}
	return newStore(d), nil
}

// bind translates only the fixed statements in this package.
func (d *database) bind(q string) string {
	if d.dialect != Postgres {
		return q
	}
	parts := strings.Split(q, "?")
	var b strings.Builder
	b.WriteString(parts[0])
	for i, part := range parts[1:] {
		b.WriteString("$" + strconv.Itoa(i+1))
		b.WriteString(part)
	}
	return b.String()
}

// migrate retains the original revision key so old and new writers cannot claim the same revision.
func (d *database) migrate(ctx context.Context) error {
	tables := map[string]string{
		"revisions": "payload " + d.blob + " NOT NULL, PRIMARY KEY(scope_key,revision)",
		"audit_log": "actor " + d.key + " NOT NULL, changed_at BIGINT NOT NULL, PRIMARY KEY(scope_key,revision)",
	}
	for _, r := range relations {
		cols := r.owner + " " + d.key + " NOT NULL"
		pk := "scope_key," + r.owner
		if r.target != "" {
			cols += ", " + r.target + " " + d.key + " NOT NULL, position_index INTEGER NOT NULL"
			pk += "," + r.target
		}
		tables[r.table] = cols + ", end_revision BIGINT, PRIMARY KEY(" + pk + ",revision)"
	}
	for name, body := range tables {
		ddl := "CREATE TABLE IF NOT EXISTS " + d.prefix + name + " (scope_key " + d.key + " NOT NULL, revision BIGINT NOT NULL, " + body + ")" + d.suffix
		if _, err := d.db.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}
	return d.backfill(ctx)
}

// backfill imports one legacy revision per transaction and resumes after the last committed audit row.
func (d *database) backfill(ctx context.Context) error {
	q := "SELECT r.scope_key,r.revision,r.payload FROM " + d.prefix + "revisions r LEFT JOIN " + d.prefix + "audit_log a ON a.scope_key=r.scope_key AND a.revision=r.revision WHERE a.revision IS NULL AND (r.scope_key>? OR (r.scope_key=? AND r.revision>?)) ORDER BY r.scope_key,r.revision LIMIT 1"
	var scope string
	var n uint64
	for {
		var raw []byte
		err := d.db.QueryRowContext(ctx, d.bind(q), scope, scope, n).Scan(&scope, &n, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !valid(scope) || n == 0 {
			return ErrInvalid
		}
		rec, err := decode(raw)
		if err != nil {
			return err
		}
		if _, err = rec.view(scope, n); err != nil {
			return err
		}
		var old record
		if n > 1 {
			_, old, err = d.load(ctx, scope, n-1, membership{all: true})
			if err != nil {
				return err
			}
		}
		if err = d.write(ctx, scope, n, old, rec, true); err != nil {
			return err
		}
	}
}

// head reads only the newest primary key under this scope.
func (d *database) head(ctx context.Context, scope string) (uint64, error) {
	var rev uint64
	err := d.db.QueryRowContext(ctx, d.bind("SELECT COALESCE(MAX(revision),0) FROM "+d.prefix+"revisions WHERE scope_key=?"), scope).Scan(&rev)
	return rev, err
}

// load pins every query to one revision, even when another writer commits between reads.
func (d *database) load(ctx context.Context, scope string, n uint64, members membership) (uint64, record, error) {
	var err error
	if n == 0 {
		n, err = d.head(ctx, scope)
		if err != nil || n == 0 {
			return 0, record{}, err
		}
	}
	rec := record{Version: 1, Roles: map[authz.Role]role{}, Members: map[string][]authz.Role{}}
	err = d.db.QueryRowContext(ctx, d.bind("SELECT actor,changed_at FROM "+d.prefix+"audit_log WHERE scope_key=? AND revision=?"), scope, n).Scan(&rec.Actor, &rec.Time)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, record{}, ErrNotFound
	}
	if err != nil {
		return 0, record{}, err
	}
	if !valid(rec.Actor) {
		return 0, record{}, ErrInvalid
	}
	for _, r := range relations {
		if r.table == "permissions" || (r.table == "subject_roles" && !members.all && members.subject == "") {
			continue
		}
		if err := d.readRows(ctx, scope, n, members.subject, r, rec); err != nil {
			return 0, record{}, err
		}
	}
	return n, rec, nil
}

// readRows limits the potentially large assignment table to one subject on grant lookups.
func (d *database) readRows(ctx context.Context, scope string, n uint64, subject string, r relation, rec record) error {
	fields := r.owner + ",''"
	if r.target != "" {
		fields = r.owner + "," + r.target
	}
	q := "SELECT " + fields + " FROM " + d.prefix + r.table + " WHERE scope_key=? AND revision<=? AND (end_revision IS NULL OR end_revision>?)"
	args := []any{scope, n, n}
	if subject != "" && r.table == "subject_roles" {
		q += " AND subject_key=?"
		args = append(args, subject)
	}
	if r.target != "" {
		q += " ORDER BY " + r.owner + ",position_index"
	}
	rows, err := d.db.QueryContext(ctx, d.bind(q), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var owner, target string
		if err = rows.Scan(&owner, &target); err != nil {
			return err
		}
		name := authz.Role(owner)
		def, ok := rec.Roles[name]
		switch r.table {
		case "roles":
			rec.Roles[name] = role{}
		case "subject_roles":
			rec.Members[owner] = append(rec.Members[owner], authz.Role(target))
		default:
			if !ok {
				return ErrInvalid
			}
			if r.table == "role_permissions" {
				def.Grants = append(def.Grants, authz.Permission(target))
			} else {
				def.Parents = append(def.Parents, authz.Role(target))
			}
			rec.Roles[name] = def
		}
	}
	return rows.Err()
}

// append claims a new revision before applying any edits.
func (d *database) append(ctx context.Context, scope string, n uint64, before, after record) error {
	return d.write(ctx, scope, n, before, after, false)
}

// execOne rejects silently skipped writes and overlapping active rows before
// the transaction can publish an audit entry for an edit that did not happen.
func execOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("authzadmin: expected one affected row, got %d", n)
	}
	return nil
}

// write commits the revision claim, audit metadata and changed relationships together.
func (d *database) write(ctx context.Context, scope string, n uint64, before, after record, legacy bool) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !legacy {
		q := "INSERT INTO " + d.prefix + "revisions (scope_key,revision,payload) VALUES (?,?,?)"
		if err = execOne(ctx, tx, d.bind(q), scope, n, []byte("v2")); err != nil {
			// Release the connection before checking for a competing insert.
			// After Commit, a visible revision could instead be our own write.
			tx.Rollback()
			if actual, readErr := d.head(ctx, scope); readErr == nil && actual >= n {
				return authz.ErrConflict
			}
			return err
		}
	}
	q := "INSERT INTO " + d.prefix + "audit_log (scope_key,revision,actor,changed_at) VALUES (?,?,?,?)"
	if err = execOne(ctx, tx, d.bind(q), scope, n, after.Actor, after.Time); err != nil {
		return err
	}
	prev, next := facts(before), facts(after)
	for f, pos := range prev {
		if i, ok := next[f]; ok && i == pos {
			delete(next, f)
			continue
		}
		r := relations[f.kind]
		q = "UPDATE " + d.prefix + r.table + " SET end_revision=? WHERE scope_key=? AND " + r.owner + "=? AND end_revision IS NULL"
		args := []any{n, scope, f.owner}
		if r.target != "" {
			q += " AND " + r.target + "=?"
			args = append(args, f.target)
		}
		if err = execOne(ctx, tx, d.bind(q), args...); err != nil {
			return err
		}
	}
	for f, pos := range next {
		r := relations[f.kind]
		cols, marks, args := r.owner, "?", []any{scope, n, f.owner}
		if r.target != "" {
			cols += "," + r.target + ",position_index"
			marks += ",?,?"
			args = append(args, f.target, pos)
		}
		q = fmt.Sprintf("INSERT INTO %s%s (scope_key,revision,%s) VALUES (?,?,%s)", d.prefix, r.table, cols, marks)
		if err = execOne(ctx, tx, d.bind(q), args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type relation struct{ table, owner, target string }

const (
	roleName = iota
	permissionName
	grant
	parentRole
	assignment
)

var relations = []relation{
	roleName:       {"roles", "role_key", ""},
	permissionName: {"permissions", "permission_key", ""},
	grant:          {"role_permissions", "role_key", "permission_key"},
	parentRole:     {"role_inheritance", "role_key", "parent_key"},
	assignment:     {"subject_roles", "subject_key", "role_key"},
}

type fact struct {
	kind          int
	owner, target string
}

// facts retains declaration order because it breaks ties between equal-length grant paths.
func facts(rec record) map[fact]int {
	out := make(map[fact]int)
	for name, def := range rec.Roles {
		out[fact{roleName, string(name), ""}] = 0
		for i, p := range def.Grants {
			out[fact{permissionName, string(p), ""}] = 0
			out[fact{grant, string(name), string(p)}] = i
		}
		for i, p := range def.Parents {
			out[fact{parentRole, string(name), string(p)}] = i
		}
	}
	for subject, roles := range rec.Members {
		for i, r := range roles {
			out[fact{assignment, subject, string(r)}] = i
		}
	}
	return out
}
