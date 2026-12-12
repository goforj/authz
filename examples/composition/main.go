// Command composition checks an owner and a scoped administrator against the same devices.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/goforj/authz"
)

type member struct {
	id, org int
	grants  authz.Grants
}

type device struct {
	owner, org int
	archived   bool
}

const (
	operator  authz.Role       = "operator"
	admin     authz.Role       = "admin"
	renameOwn authz.Permission = "rename"
	renameAny authz.Permission = "rename:any"
)

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run simulates two verified actors and a list of devices.
func run() error {
	access, err := authz.NewRoles(
		operator.Can(renameOwn),
		admin.Can(renameAny).Inherits(operator),
	)
	if err != nil {
		return err
	}
	current := member{7, 1, access.Grants(operator)}
	resolve := func(context.Context) (member, bool) { return current, true }
	rename := authz.Bind(resolve, authz.All(
		sameOrganization,
		authz.Not(archived),
		authz.Any(owner, administrator),
	))
	devices := []device{
		{owner: 7, org: 1},
		{owner: 8, org: 1},
		{owner: 7, org: 2},
		{owner: 7, org: 1, archived: true},
	}
	ctx := context.Background()
	allowed, err := rename.CanMany(ctx, devices)
	if err != nil {
		return err
	}
	fmt.Println("Operator:", allowed)
	// Operator: [true false false false]
	current.grants = access.Grants(admin)
	allowed, err = rename.CanMany(ctx, devices)
	if err != nil {
		return err
	}
	fmt.Println("Admin:", allowed)
	// Admin: [true true false false]
	return nil
}

// sameOrganization keeps tenant isolation outside the administrator override.
func sameOrganization(_ context.Context, m member, d device) error {
	if m.org != d.org {
		return authz.ErrHidden
	}
	return nil
}

// archived is a positive predicate. Not reverses its ordinary denial.
func archived(_ context.Context, _ member, d device) error {
	if !d.archived {
		return authz.ErrDenied
	}
	return nil
}

// administrator checks an explicit grant rather than a special role name.
func administrator(_ context.Context, m member, _ device) error {
	return m.grants.Require(renameAny)
}

// owner requires both a grant and ownership of the stored device.
func owner(_ context.Context, m member, d device) error {
	if m.id != d.owner {
		return authz.Deny("device belongs to another member")
	}
	return m.grants.Require(renameOwn)
}
