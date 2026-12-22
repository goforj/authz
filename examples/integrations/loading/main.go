// Command loading transfers a role in one edit and checks both members through GoForj Cache.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/goforj/authz/rbac"
	"github.com/goforj/authz/rbac/ormrbac"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/cache"
	"goforj.dev/orm"
)

// main reports the error after the example releases its database.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run keeps the role history in a SQLite file for the lifetime of the example.
func run() error {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "authz-roles-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	db, err := sql.Open("sqlite3", filepath.Join(dir, "roles.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	source, err := ormrbac.Open(db, orm.Config{Dialect: orm.SQLite}, "authz_")
	if err != nil {
		return err
	}
	if err := source.Migrate(ctx); err != nil {
		return err
	}
	roles, err := rbac.NewCached(ctx, source, rbac.CacheConfig{
		Store: cache.NewMemoryStore(ctx),
	})
	if err != nil {
		return err
	}
	editor := roles.Scope("north").As("provisioner")
	if err := editor.Apply(ctx, 0, rbac.Create("reader", "read"), rbac.Assign("alice", "reader")); err != nil {
		return err
	}
	alice, err := roles.Lookup(ctx, "north", "alice")
	if err != nil {
		return err
	}
	fmt.Println("Can Alice read?", alice.Grants.Can("read"))
	// Can Alice read? true

	// A second writer transfers the role without touching this process's cache.
	writer := source.Scope("north").As("operator")
	if err := writer.Apply(ctx, alice.Revision,
		rbac.Remove("alice", "reader"),
		rbac.Assign("bob", "reader"),
	); err != nil {
		return err
	}
	grants, err := roles.Grants(ctx, "north", "alice")
	if err != nil {
		return err
	}
	fmt.Println("Can Alice still read?", grants.Can("read"))
	// Can Alice still read? false

	bob, err := roles.Grants(ctx, "north", "bob")
	if err != nil {
		return err
	}
	fmt.Println("Can Bob read?", bob.Can("read"))
	// Can Bob read? true
	return nil
}
