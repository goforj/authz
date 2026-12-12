// Command grants combines two roles for one member and lists effective permissions.
package main

import (
	"fmt"
	"log"

	"github.com/goforj/authz"
)

// main separates application-wide grants from record-specific policy checks.
func main() {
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
		log.Fatal(err)
	}
	grants := access.Snapshot().Grants(viewer, reporter)
	fmt.Println(grants.Permissions())
	// [export read]
	fmt.Println("Export:", grants.Allows(export))
	// Export: true
	fmt.Println(grants.Require(rename))
	// authz: permission denied
}
