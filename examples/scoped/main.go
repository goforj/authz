// Command scoped provisions a role and assigns it within one organization.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run runs as a trusted provisioning job with independent authority to edit roles.
func run() error {
	const (
		editor  authz.Role       = "editor"
		publish authz.Permission = "article:publish"
	)
	ctx := context.Background()
	store := authzadmin.NewMemory()
	north := store.Scope("north")
	roles := north.As("provisioner")
	if err := roles.CreateRole(ctx, editor, publish); err != nil {
		return err
	}
	if err := roles.Assign(ctx, "alice", editor); err != nil {
		return err
	}
	view, err := north.Read(ctx)
	if err != nil {
		return err
	}
	fmt.Println("Can publish:", view.Allows("alice", publish))
	// Can publish: true
	return nil
}
