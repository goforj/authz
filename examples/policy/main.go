// Command policy shares a rename policy between a request and a queued operation.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/goforj/authz"
)

type member struct {
	account, org int
	roles        []authz.Role
}
type device struct {
	owner, org int
	name       string
}

const (
	operator     authz.Role       = "operator"
	renameDevice authz.Permission = "rename"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run simulates a worker resolving membership again after revocation.
func run() error {
	access, err := authz.New(authz.Catalog{
		Permissions: []authz.Permission{renameDevice},
		Roles:       map[authz.Role][]authz.Permission{operator: {renameDevice}},
	})
	if err != nil {
		return err
	}
	current := member{7, 1, []authz.Role{operator}}
	resolve := func(context.Context) (member, bool) { return current, true }
	rename := renameRule(access, resolve)
	ctx := context.Background()
	d := device{7, 1, "pump"}
	visible, err := rename.Can(ctx, d)
	if err != nil {
		return err
	}
	fmt.Println("Show button:", visible)
	// Show button: true
	current.roles = nil
	if err := applyRename(ctx, rename, &d); err != nil && !authz.Refused(err) {
		return err
	}
	fmt.Println("Device:", d.name)
	// Device: pump
	return nil
}

// renameRule combines a scoped permission and a record-specific constraint.
func renameRule(access *authz.Access, resolve func(context.Context) (member, bool)) authz.Rule[device] {
	return authz.Bind(resolve, func(_ context.Context, m member, d device) error {
		if m.org != d.org {
			return authz.ErrHidden
		}
		if m.account != d.owner || !access.Allows(m.roles, renameDevice) {
			return authz.ErrDenied
		}
		return nil
	})
}

// applyRename checks current access immediately before changing the device.
func applyRename(ctx context.Context, rename authz.Rule[device], d *device) error {
	if err := rename.Require(ctx, *d); err != nil {
		return err
	}
	d.name = "backup"
	return nil
}
