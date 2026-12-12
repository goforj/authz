// Command persistence reads revisioned permissions from SQLite through GoForj Cache.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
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

// run keeps the example database private to one SQLite connection.
func run() error {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := authzadmin.NewSQL(db, authzadmin.SQLite)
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
		authzadmin.Create(viewer, read),
		authzadmin.Assign("alice", viewer),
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
