// Command casbin adapts a tenant-scoped enforcer to a typed policy.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/goforj/authz"
)

const definition = `[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.dom == p.dom && r.obj == p.obj && r.act == p.act && g(r.sub, p.sub, r.dom)`

type device struct{ organization string }

// main reports command failures to the shell.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run gives the same role different membership across two organizations.
func run() error {
	m, err := model.NewModelFromString(definition)
	if err != nil {
		return err
	}
	e, err := casbin.NewSyncedEnforcer(m)
	if err != nil {
		return err
	}
	for _, org := range []string{"north", "south"} {
		if _, err := e.AddPolicy("role:viewer", org, "device", "read"); err != nil {
			return err
		}
	}
	if _, err := e.AddGroupingPolicy("user:alice", "role:viewer", "north"); err != nil {
		return err
	}
	actor := func(context.Context) (string, bool) { return "user:alice", true }
	read := authz.Bind(actor, func(_ context.Context, user string, d device) error {
		ok, err := e.Enforce(user, d.organization, "device", "read")
		if err != nil {
			return err
		}
		if !ok {
			return authz.ErrDenied
		}
		return nil
	})
	for _, org := range []string{"north", "south"} {
		ok, err := read.Can(context.Background(), device{org})
		if err != nil {
			return err
		}
		fmt.Println(org, ok)
		// north true
		// south false
	}
	return nil
}
