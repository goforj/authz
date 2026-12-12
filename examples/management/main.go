// Command management revokes an inherited permission and inspects the previous revision.
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

// main seeds a new organization and applies a trusted administrator's edit.
func main() {
	const (
		viewer authz.Role       = "viewer"
		editor authz.Role       = "editor"
		read   authz.Permission = "device:read"
	)
	ctx := context.Background()
	store := authzadmin.NewMemory()
	first, err := store.Apply(ctx, "north", "setup", 0,
		authzadmin.Create(viewer, read),
		authzadmin.Create(editor),
		authzadmin.Inherit(editor, viewer),
		authzadmin.Assign("alice", editor),
	)
	if err != nil {
		log.Fatal(err)
	}
	current, err := store.Apply(ctx, "north", "pat", first.Revision(),
		authzadmin.Revoke(viewer, read),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("After edit by", current.Actor(), current.Allows("alice", read))
	// After edit by pat false
	previous, err := store.At(ctx, "north", first.Revision())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Previous grant path:", previous.Explain("alice", read).Path)
	// Previous grant path: [editor viewer]
}
