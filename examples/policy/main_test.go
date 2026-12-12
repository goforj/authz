package main

import (
	"context"
	"testing"

	"github.com/goforj/authz"
)

// TestRename exercises both the UI decision and the write after membership changes.
func TestRename(t *testing.T) {
	ctx := context.Background()
	access, err := authz.New(authz.Catalog{Permissions: []authz.Permission{renameDevice}, Roles: map[authz.Role][]authz.Permission{operator: {renameDevice}}})
	if err != nil {
		t.Fatal(err)
	}
	actor := member{7, 1, []authz.Role{operator}}
	rule := renameRule(access, func(context.Context) (member, bool) { return actor, true })
	for _, tc := range []struct {
		owner, org int
		want       error
	}{{7, 1, nil}, {8, 1, authz.ErrDenied}, {7, 2, authz.ErrHidden}} {
		d := device{tc.owner, tc.org, "pump"}
		show, err := rule.Can(ctx, d)
		if err != nil || show != (tc.want == nil) {
			t.Fatal(tc, show, err)
		}
		if err := applyRename(ctx, rule, &d); err != tc.want || (d.name == "backup") != (err == nil) {
			t.Fatal(tc, d, err)
		}
	}
	d := device{7, 1, "pump"}
	actor.roles = nil
	if err := applyRename(ctx, rule, &d); err != authz.ErrDenied || d.name != "pump" {
		t.Fatal(err, d)
	}
}
