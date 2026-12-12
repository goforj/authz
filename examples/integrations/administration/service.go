package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
)

type service struct {
	db        *sql.DB
	directory *authzcache.Directory
}

// state keeps a small organization's roles and assignments in one revision.
type state struct {
	Catalog authz.Catalog
	Members map[string][]authz.Role
}

// seed gives the same role different grants in two organizations.
func (s service) seed(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
 CREATE TABLE organizations (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, data BLOB NOT NULL);
 CREATE TABLE audit (organization TEXT, revision INTEGER, actor TEXT, kind TEXT, target TEXT, PRIMARY KEY(organization, revision));`)
	if err != nil {
		return err
	}
	for _, org := range []string{"north", "south"} {
		roles := map[authz.Role][]authz.Permission{"operator": {"read"}, "manager": {"manage"}, "auditor": {"audit"}}
		if org == "north" {
			roles["operator"] = append(roles["operator"], "rename")
		}
		st := state{authz.Catalog{Permissions: []authz.Permission{"read", "rename", "manage", "audit"}, Roles: roles},
			map[string][]authz.Role{"alice": {"operator"}, "pat": {"manager"}, "bob": {}, "kim": {"auditor"}}}
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, "INSERT INTO organizations VALUES (?,1,?)", org, data); err != nil {
			return err
		}
	}
	return nil
}

// resolve uses a trusted database revision even on a cache hit. A miss must load
// the exact same revision, so a delayed fill cannot overwrite a later revocation.
func (s service) resolve(ctx context.Context, org, subject string) (authz.Grants, error) {
	var rev uint64
	if err := s.db.QueryRowContext(ctx, "SELECT revision FROM organizations WHERE id=?", org).Scan(&rev); err != nil {
		return authz.Grants{}, err
	}
	grants, err := s.directory.Grants(ctx, org, subject, rev)
	if err != authzcache.ErrMiss {
		return grants, err
	}
	var data []byte
	err = s.db.QueryRowContext(ctx, "SELECT data FROM organizations WHERE id=? AND revision=?", org, rev).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return authz.Grants{}, authz.ErrConflict
	}
	if err != nil {
		return authz.Grants{}, err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return authz.Grants{}, err
	}
	access, err := authz.New(st.Catalog)
	if err != nil {
		return authz.Grants{}, err
	}
	grants = access.Snapshot().Grants(st.Members[subject]...)
	if err := s.directory.PutGrants(ctx, org, subject, rev, grants); err != nil {
		return authz.Grants{}, err
	}
	return grants, nil
}

// change replaces either one role definition or one member's role list.
type change struct {
	role        authz.Role
	permissions []authz.Permission
	member      string
	roles       []authz.Role
}

// delegable keeps privileged operations outside this editor, even for a manager.
func delegable(keys []authz.Permission) bool {
	for _, key := range keys {
		if key != "read" && key != "rename" {
			return false
		}
	}
	return true
}

// apply checks both old and new authority so a manager cannot rewrite a privileged role.
func (c change) apply(st *state, actor string) error {
	if (c.role == "") == (c.member == "") {
		return authz.ErrDenied
	}
	if c.role != "" {
		if len(c.roles) > 0 || slices.Contains(st.Members[actor], c.role) || !delegable(st.Catalog.Roles[c.role]) || !delegable(c.permissions) {
			return authz.ErrDenied
		}
		st.Catalog.Roles[c.role] = c.permissions
	} else {
		current, ok := st.Members[c.member]
		if !ok || c.member == actor || len(c.permissions) > 0 {
			return authz.ErrDenied
		}
		for _, r := range slices.Concat(current, c.roles) {
			keys, known := st.Catalog.Roles[r]
			if !known || !delegable(keys) {
				return authz.ErrDenied
			}
		}
		st.Members[c.member] = c.roles
	}
	_, err := authz.New(st.Catalog)
	return err
}

// edit trusts only the authenticated actor ID and authorizes against the state being edited.
// The conditional update and audit insert commit together. No cache write is required.
func (s service) edit(ctx context.Context, org, actor string, expected uint64, c change) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var data []byte
	if err := tx.QueryRowContext(ctx, "SELECT data FROM organizations WHERE id=? AND revision=?", org, expected).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return authz.ErrConflict
		}
		return err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	access, err := authz.New(st.Catalog)
	if err != nil {
		return err
	}
	if !access.Allows(st.Members[actor], "manage") {
		return authz.ErrDenied
	}
	if err := c.apply(&st, actor); err != nil {
		return err
	}
	data, err = json.Marshal(st)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE organizations SET data=?,revision=revision+1 WHERE id=? AND revision=?", data, org, expected)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return authz.ErrConflict
	}
	kind, target := "member", c.member
	if c.role != "" {
		kind, target = "role", string(c.role)
	}
	result, err = tx.ExecContext(ctx, "INSERT INTO audit VALUES (?,?,?,?,?)", org, expected+1, actor, kind, target)
	if err != nil {
		return err
	}
	n, err = result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("administration: expected one audit entry")
	}
	return tx.Commit()
}
