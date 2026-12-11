// Command quickstart checks a member's roles against application-defined permissions.
package main

import (
	"fmt"
	"log"

	"github.com/goforj/authz"
)

// main checks two actions using the same roles.
func main() {
	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{"device:read", "device:rename"},
		Roles: map[authz.Role][]authz.Permission{
			"viewer":   {"device:read"},
			"operator": {"device:read", "device:rename"},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	roles := []authz.Role{"viewer"}
	fmt.Println("Read:", access.Allows(roles, "device:read"))
	// Read: true
	fmt.Println("Rename:", access.Allows(roles, "device:rename"))
	// Rename: false
}
