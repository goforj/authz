// Command grouped validates role and permission names against a device catalog.
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/goforj/authz"
	"github.com/goforj/authz/examples/grouped/devices"
)

// main checks known references at startup and an editor-supplied action at runtime.
func main() {
	const viewer authz.Role = "viewer"
	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{devices.Read, devices.Rename},
		Roles:       map[authz.Role][]authz.Permission{viewer: {devices.Read}},
	})
	if err != nil {
		log.Fatal(err)
	}
	snapshot := access.Snapshot()
	if err := snapshot.ValidatePermissions(devices.Read, devices.Rename); err != nil {
		log.Fatal(err)
	}
	if err := snapshot.ValidateRoles(viewer); err != nil {
		log.Fatal(err)
	}
	roles := []authz.Role{viewer}
	allowed, err := access.Check(roles, devices.Rename)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Rename allowed:", allowed)
	// Rename allowed: false
	action := "renmae"
	_, err = access.Check(roles, devices.Resource.Permission(action))
	fmt.Println("Unknown permission:", errors.Is(err, authz.ErrUnknownPermission))
	// Unknown permission: true
}
