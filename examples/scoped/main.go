// Command scoped provisions a role and assigns it within one organization.
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

// main runs as a trusted provisioning job with independent authority to edit roles.
func main() {
	const (
		editor  authz.Role       = "editor"
		publish authz.Permission = "article:publish"
	)
	ctx := context.Background()
	store := authzadmin.NewMemory()
	north := store.Scope("north")
	roles := north.As("provisioner")
	if err := roles.CreateRole(ctx, editor, publish); err != nil {
		log.Fatal(err)
	}
	if err := roles.Assign(ctx, "alice", editor); err != nil {
		log.Fatal(err)
	}
	view, err := north.Read(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Can publish:", view.Allows("alice", publish))
	// Can publish: true
}
