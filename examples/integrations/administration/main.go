// Command administration edits roles and membership with an audit trail in SQLite.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/cache"
)

// main uses a private database and a memory cache. The same service works with Redis.
func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run demonstrates a cached permission losing its grant after a committed edit.
func run(ctx context.Context) error {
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
	directory, err := authzcache.New(cache.NewMemoryStore(ctx), "demo", time.Minute)
	if err != nil {
		return err
	}
	app := service{db, directory}
	if err := app.seed(ctx); err != nil {
		return err
	}
	before, err := app.resolve(ctx, "north", "alice")
	if err != nil {
		return err
	}
	fmt.Println("Can rename:", before.Allows("rename"))
	// Can rename: true
	if err := app.edit(ctx, "north", "pat", 1, change{role: "operator", permissions: []authz.Permission{"read"}}); err != nil {
		return err
	}
	after, err := app.resolve(ctx, "north", "alice")
	if err != nil {
		return err
	}
	fmt.Println("After role edit:", after.Allows("rename"))
	// After role edit: false
	err = app.edit(ctx, "north", "pat", 1, change{member: "bob", roles: []authz.Role{"operator"}})
	if err != authz.ErrConflict {
		return fmt.Errorf("expected a stale edit conflict, got %v", err)
	}
	fmt.Println("Stale edit rejected")
	// Stale edit rejected
	return nil
}
