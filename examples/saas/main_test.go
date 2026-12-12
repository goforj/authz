package main

import (
	"context"
	"testing"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

// TestTenantBoundary exercises direct policy calls independently of report visibility.
func TestTenantBoundary(t *testing.T) {
	ctx := context.Background()
	store := authzadmin.NewMemory()
	if err := provision(ctx, store); err != nil {
		t.Fatal(err)
	}
	alice := session{"north", "alice"}
	pat := session{"north", "pat"}
	rule := publishRule(store, alice)
	draft := article{"north", "bob"}
	if err := rule.Require(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if err := rule.Require(ctx, article{"south", "bob"}); err != authz.ErrHidden {
		t.Fatal(err)
	}
	if err := rule.Require(ctx, article{"north", "alice"}); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := publishRule(store, session{}).Require(ctx, draft); err != authz.ErrUnauthenticated {
		t.Fatal(err)
	}
	if _, err := review(ctx, store, session{"south", "pat"}); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := removePublisher(ctx, store, alice, "north", 1, "bob"); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := removePublisher(ctx, store, pat, "south", 1, "alice"); err != authz.ErrConflict {
		t.Fatal(err)
	}
	if err := removePublisher(ctx, store, pat, "north", 1, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := rule.Require(ctx, draft); err != authz.ErrDenied {
		t.Fatal(err)
	}
	if err := removePublisher(ctx, store, pat, "north", 1, "bob"); err != authz.ErrConflict {
		t.Fatal(err)
	}
	view, err := review(ctx, store, pat)
	if err != nil || view.Actor() != "pat" || !view.Allows("bob", publish) {
		t.Fatal(err)
	}
	if err := store.Scope("north").As("setup").Remove(ctx, "pat", manager); err != nil {
		t.Fatal(err)
	}
	if err := removePublisher(ctx, store, pat, view.Scope(), view.Revision(), "bob"); err != authz.ErrDenied {
		t.Fatal(err)
	}
}
