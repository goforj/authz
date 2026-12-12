// Command editor revokes a grant and detects a stale edit.
package main

import (
	"fmt"
	"log"

	"github.com/goforj/authz"
)

// main models two authorized editors starting from the same revision.
func main() {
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
		log.Fatal(err)
	}
	roles := []authz.Role{viewer}
	before := access.Snapshot()
	fmt.Println("Before:", before.Allows(roles, read))
	// Before: true
	edit := before.Catalog()
	delete(edit.Roles, viewer)
	if err := access.Replace(before.Revision(), edit); err != nil {
		log.Fatal(err)
	}
	fmt.Println("After:", access.Allows(roles, read))
	// After: false
	err = access.Replace(before.Revision(), catalog)
	fmt.Println("Conflict:", err == authz.ErrConflict)
	// Conflict: true
}
