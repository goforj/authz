// Command explain traces a permission to the role that granted it.
package main

import (
	"fmt"

	"github.com/goforj/authz"
)

// main follows a grant through a parent role.
func main() {
	const (
		viewer authz.Role       = "viewer"
		editor authz.Role       = "editor"
		read   authz.Permission = "device:read"
	)
	access := authz.MustNew(viewer.Can(read), editor.Inherits(viewer))
	decision := access.Explain([]authz.Role{editor}, read)
	fmt.Println(decision.Allowed, decision.Reason, decision.Path)
	// true inherited grant [editor viewer]
}
