// Command inheritance revokes an inherited grant while preserving a direct permission.
package main

import (
	"fmt"
	"log"

	"github.com/goforj/authz"
)

// main removes export from a parent role and refreshes the member's grants.
func main() {
	const (
		viewer     authz.Role       = "viewer"
		editorRole authz.Role       = "editor"
		read       authz.Permission = "read"
		export     authz.Permission = "export"
		rename     authz.Permission = "rename"
	)

	editor := editorRole.Can(rename).Inherits(viewer)
	access := authz.MustNew(viewer.Can(read, export), editor)
	before := access.Snapshot()
	fmt.Println("Before:", before.Grants(editorRole).Permissions())
	// Before: [export read rename]
	if err := access.ReplaceRoles(before.Revision(), viewer.Can(read), editor); err != nil {
		log.Fatal(err)
	}
	fmt.Println("After:", access.Grants(editorRole).Permissions())
	// After: [read rename]
}
