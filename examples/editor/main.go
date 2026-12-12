// Command editor revokes a grant and detects a stale edit.
package main

import (
	"fmt"
	"os"

	"github.com/goforj/authz"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run models two authorized editors starting from the same revision.
func run() error {
	const (
		viewer authz.Role       = "viewer"
		read   authz.Permission = "read"
	)

	catalog := authz.Catalog{
		Permissions: []authz.Permission{read},
		Roles:       map[authz.Role][]authz.Permission{viewer: {read}},
	}
	access, err := authz.New(catalog)
	if err != nil {
		return err
	}
	roles := []authz.Role{viewer}
	before := access.Snapshot()
	fmt.Println("Before:", before.Allows(roles, read))
	// Before: true
	edit := before.Catalog()
	delete(edit.Roles, viewer)
	if err := access.Replace(before.Revision(), edit); err != nil {
		return err
	}
	fmt.Println("After:", access.Allows(roles, read))
	// After: false
	err = access.Replace(before.Revision(), catalog)
	fmt.Println("Conflict:", err == authz.ErrConflict)
	// Conflict: true
	return nil
}
