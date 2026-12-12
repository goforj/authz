// Command quickstart checks a member's inherited permissions.
package main

import (
	"fmt"

	"github.com/goforj/authz"
)

const (
	viewer   authz.Role = "viewer"
	operator authz.Role = "operator"
	manager  authz.Role = "manager"

	deviceRead   authz.Permission = "device:read"
	deviceRename authz.Permission = "device:rename"
	deviceDelete authz.Permission = "device:delete"
)

// main declares application roles at startup and checks one member.
func main() {
	access := authz.MustNew(
		viewer.Can(deviceRead),
		operator.Can(deviceRename).Inherits(viewer),
		manager.Can(deviceDelete).Inherits(operator),
	)
	user := access.Grants(operator)
	fmt.Println("Show actions:", user.CanAny(deviceRename, deviceDelete))
	// Show actions: true
	fmt.Println("Edit:", user.CanAll(deviceRead, deviceRename))
	// Edit: true
	fmt.Println("Remove:", user.Can(deviceDelete))
	// Remove: false
}
