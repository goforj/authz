// Command persistence reads revisioned permissions from SQLite through GoForj Cache.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/cache"
)

// main reports failures after the example has released its resources.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run uses a disposable SQLite file so repeated runs start with an empty database.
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
	store, err := rbac.NewSQL(db, rbac.SQLite)
	if err != nil {
		return err
	}
	if err := store.Migrate(ctx); err != nil {
		return err
	}
	store, err = store.WithCache(cache.NewMemoryStore(ctx), "demo", time.Minute)
	if err != nil {
		return err
	}

	const viewer authz.Role = "viewer"
	const read authz.Permission = "device:read"
	_, err = store.Apply(ctx, "north", "setup", 0,
		rbac.Create(viewer, read),
		rbac.Assign("alice", viewer),
	)
	if err != nil {
		return err
	}
	grants, err := store.Grants(ctx, "north", "alice")
	if err != nil {
		return err
	}
	fmt.Println("Can read:", grants.Can(read))
	// Can read: true
	return nil
}
