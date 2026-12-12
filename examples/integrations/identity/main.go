// Command identity checks ownership with an authenticated principal.
package main

import (
	"context"
	"fmt"

	"github.com/goforj/auth"
	"github.com/goforj/authz"
)

type device struct{ owner int64 }

// main supplies a test identity. In a server, authentication middleware provides ctx.
func main() {
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{AccountID: 7, SessionID: "example"})
	rename := authz.Bind(auth.FromContext, func(_ context.Context, p auth.Principal, d device) error {
		if p.AccountID != d.owner {
			return authz.ErrHidden
		}
		return nil
	})
	fmt.Println("Owner:", rename.Require(ctx, device{7}) == nil)
	// Owner: true
	fmt.Println("Other account:", rename.Require(ctx, device{8}) == nil)
	// Other account: false
}
