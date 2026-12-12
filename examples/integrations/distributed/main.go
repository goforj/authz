// Command distributed uses one policy with memory or Redis.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
)

const (
	viewer     authz.Role       = "viewer"
	deviceRead authz.Permission = "device:read"
)

// main reports failures after the example has released its resources.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run uses a unique namespace so running the example cannot edit live grants.
func run() error {
	ctx := context.Background()
	store := cache.NewMemoryStore(ctx)
	if addr := os.Getenv("AUTHZ_EXAMPLE_REDIS"); addr != "" {
		client := redis.NewClient(&redis.Options{Addr: addr})
		defer client.Close()
		store = rediscache.New(rediscache.Config{Client: client})
	}
	directory, err := authzcache.New(store, fmt.Sprintf("demo-%d", time.Now().UnixNano()), time.Minute)
	if err != nil {
		return err
	}
	catalog := authz.Catalog{
		Permissions: []authz.Permission{deviceRead},
		Roles:       map[authz.Role][]authz.Permission{viewer: {deviceRead}},
	}
	if err := directory.PutCatalog(ctx, "north", catalog); err != nil {
		return err
	}
	for _, roles := range [][]authz.Role{{viewer}, {}} {
		if err := directory.PutRoles(ctx, "north", "alice", roles); err != nil {
			return err
		}
		err := read(ctx, directory, "north", "alice")
		fmt.Println("Read device:", err == nil)
		// Read device: true
		// Read device: false
		if err != nil && err != authz.ErrDenied {
			return err
		}
	}
	return nil
}

// read resolves the current assignments and definitions once per operation.
func read(ctx context.Context, d *authzcache.Directory, organization, account string) error {
	roles, err := d.Roles(ctx, organization, account)
	if err != nil {
		return err
	}
	grants, err := d.Catalog(ctx, organization)
	if err != nil {
		return err
	}
	if !grants.Allows(roles, deviceRead) {
		return authz.ErrDenied
	}
	return nil
}
