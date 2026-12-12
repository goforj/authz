// Command persistence reads revisioned permissions from SQLite through GoForj Cache.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
	"github.com/goforj/authz/authzcache"
	_ "github.com/mattn/go-sqlite3"
	"goforj.dev/cache"
)

// main keeps the example database private to one SQLite connection.
func main() {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := authzadmin.NewSQL(db, authzadmin.SQLite)
	if err != nil {
		log.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	directory, err := authzcache.New(cache.NewMemoryStore(ctx), "demo", time.Minute)
	if err != nil {
		log.Fatal(err)
	}

	const viewer authz.Role = "viewer"
	const read authz.Permission = "device:read"
	_, err = store.Apply(ctx, "north", "setup", 0,
		authzadmin.Create(viewer, read),
		authzadmin.Assign("alice", viewer),
	)
	if err != nil {
		log.Fatal(err)
	}
	grants, err := store.CachedGrants(ctx, directory, "north", "alice")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Can read:", grants.Can(read))
	// Can read: true
}
