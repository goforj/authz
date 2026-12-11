// Command quickstart checks a member's inherited permissions.
package main

import (
	"fmt"

	"github.com/goforj/authz"
)

// main declares application roles at startup and checks one member.
func main() {
	access := authz.MustNew(
		authz.Role("viewer").Can("device:read"),
		authz.Role("operator").Can("device:rename").Inherits("viewer"),
	)
	user := access.Grants("operator")
	fmt.Println("Read:", user.Can("device:read"))
	// Read: true
	fmt.Println("Edit:", user.CanAll("device:read", "device:rename"))
	// Edit: true
	fmt.Println("Remove:", user.CanAny("device:delete", "device:archive"))
	// Remove: false
}
