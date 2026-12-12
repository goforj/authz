// Command saas reviews publishing access across two organizations and revokes a membership.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

const (
	publisher authz.Role       = "publisher"
	lead      authz.Role       = "lead"
	manager   authz.Role       = "manager"
	publish   authz.Permission = "article.publish"
	manage    authz.Permission = "publishing.manage"
)

type session struct{ org, user string }
type article struct{ org, author string }

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run uses synthetic sessions in place of a verified sign-in and organization selection.
func run() error {
	ctx := context.Background()
	store := authzadmin.NewMemory()
	if err := provision(ctx, store); err != nil {
		return err
	}
	pat := session{"north", "pat"}
	view, err := review(ctx, store, pat)
	if err != nil {
		return err
	}
	fmt.Println("Roles:", view.RoleNames())
	// Roles: [lead manager publisher]
	fmt.Println("Permissions:", view.Permissions())
	// Permissions: [article.publish publishing.manage]
	direct, err := view.SubjectsWithRole(publisher)
	if err != nil {
		return err
	}
	fmt.Println("Assigned publisher:", direct)
	// Assigned publisher: [bob]
	publishers, err := view.SubjectsWithPermission(publish)
	if err != nil {
		return err
	}
	fmt.Println("Publishing grants:", publishers)
	// Publishing grants: [alice bob]
	fmt.Println("Alice's grant path:", view.Explain("alice", publish).Path)
	// Alice's grant path: [lead publisher]

	alice := session{"north", "alice"}
	draft := article{"north", "bob"}
	allowed, err := publishRule(store, alice).Can(ctx, draft)
	if err != nil {
		return err
	}
	fmt.Println("Alice can publish Bob's draft:", allowed)
	// Alice can publish Bob's draft: true
	if err := removePublisher(ctx, store, pat, view.Scope(), view.Revision(), "alice"); err != nil {
		return err
	}
	allowed, err = publishRule(store, alice).Can(ctx, draft)
	if err != nil {
		return err
	}
	fmt.Println("After revocation in north:", allowed)
	// After revocation in north: false
	south := session{"south", "alice"}
	allowed, err = publishRule(store, south).Can(ctx, article{"south", "bob"})
	if err != nil {
		return err
	}
	fmt.Println("Still allowed in south:", allowed)
	// Still allowed in south: true
	return nil
}

// provision seeds overlapping identities and role names in two separate organizations.
func provision(ctx context.Context, store *authzadmin.Store) error {
	for _, org := range []string{"north", "south"} {
		changes := []authzadmin.Change{
			authzadmin.Create(publisher, publish),
			authzadmin.Create(lead), authzadmin.Inherit(lead, publisher),
			authzadmin.Create(manager, manage),
			authzadmin.Assign("alice", lead),
		}
		if org == "north" {
			changes = append(changes, authzadmin.Assign("pat", manager), authzadmin.Assign("bob", publisher))
		}
		if _, err := store.Apply(ctx, org, "setup", 0, changes...); err != nil {
			return err
		}
	}
	return nil
}
