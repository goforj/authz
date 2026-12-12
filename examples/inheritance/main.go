// Command inheritance revokes an inherited grant while preserving a direct permission.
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

// run removes export from a parent role and refreshes the member's grants.
func run() error {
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
		return err
	}
	fmt.Println("After:", access.Grants(editorRole).Permissions())
	// After: [read rename]
	return nil
}
