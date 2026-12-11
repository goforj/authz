// Command inheritance revokes an inherited grant while preserving a direct permission.
package main

import (
	"fmt"
	"log"

	"github.com/goforj/authz"
)

// main removes export from a parent role and refreshes the member's grants.
func main() {
	viewer := authz.Role("viewer")
	editor := authz.Role("editor").Can("rename").Inherits(viewer)
	access := authz.MustNew(viewer.Can("read", "export"), editor)
	before := access.Snapshot()
	fmt.Println("Before:", before.Grants("editor").Permissions())
	// Before: [export read rename]
	if err := access.ReplaceRoles(before.Revision(), viewer.Can("read"), editor); err != nil {
		log.Fatal(err)
	}
	fmt.Println("After:", access.Grants("editor").Permissions())
	// After: [read rename]
}
