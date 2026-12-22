// Command scoped provisions a role and assigns it within one organization.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/goforj/authz"
	"github.com/goforj/authz/rbac"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run provisions a trusted workspace and then checks just one member.
func run() error {
	const workspace = "north"
	const (
		editor  authz.Role       = "editor"
		publish authz.Permission = "article:publish"
	)
	ctx := context.Background()
	store := rbac.NewMemory()
	roles := store.Scope(workspace).As("provisioner")
	if err := roles.CreateRole(ctx, editor, publish); err != nil {
		return err
	}
	if err := roles.Assign(ctx, "alice", editor); err != nil {
		return err
	}
	grants, err := store.Grants(ctx, workspace, "alice")
	if err != nil {
		return err
	}
	if err := grants.Require(publish); err != nil {
		return err
	}
	fmt.Println("Alice can publish in", workspace)
	// Alice can publish in north
	return nil
}
