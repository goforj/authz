// Command grouped validates role and permission names against a device catalog.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/goforj/authz"
	"github.com/goforj/authz/examples/grouped/devices"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run checks known references at startup and an editor-supplied action at runtime.
func run() error {
	const viewer authz.Role = "viewer"
	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{devices.Read, devices.Rename},
		Roles:       map[authz.Role][]authz.Permission{viewer: {devices.Read}},
	})
	if err != nil {
		return err
	}
	snapshot := access.Snapshot()
	if err := snapshot.ValidatePermissions(devices.Read, devices.Rename); err != nil {
		return err
	}
	if err := snapshot.ValidateRoles(viewer); err != nil {
		return err
	}
	roles := []authz.Role{viewer}
	allowed, err := access.Check(roles, devices.Rename)
	if err != nil {
		return err
	}
	fmt.Println("Rename allowed:", allowed)
	// Rename allowed: false
	action := "renmae"
	_, err = access.Check(roles, devices.Resource.Permission(action))
	fmt.Println("Unknown permission:", errors.Is(err, authz.ErrUnknownPermission))
	// Unknown permission: true
	return nil
}
