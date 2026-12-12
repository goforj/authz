// Command grants combines two roles for one member and lists effective permissions.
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

// run separates application-wide grants from record-specific policy checks.
func run() error {
	const (
		viewer   authz.Role       = "viewer"
		reporter authz.Role       = "reporter"
		read     authz.Permission = "read"
		export   authz.Permission = "export"
		rename   authz.Permission = "rename"
	)

	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{read, export, rename},
		Roles: map[authz.Role][]authz.Permission{
			viewer:   {read},
			reporter: {read, export},
		},
	})
	if err != nil {
		return err
	}
	grants := access.Snapshot().Grants(viewer, reporter)
	fmt.Println(grants.Permissions())
	// [export read]
	fmt.Println("Export:", grants.Allows(export))
	// Export: true
	fmt.Println(grants.Require(rename))
	// authz: permission denied
	return nil
}
