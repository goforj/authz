package main

import (
	"context"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzadmin"
)

// review checks the manager's authority against the same view used for the report.
func review(ctx context.Context, store *authzadmin.Store, actor session) (authzadmin.View, error) {
	view, err := store.Read(ctx, actor.org)
	if err != nil {
		return authzadmin.View{}, err
	}
	if !view.Allows(actor.user, manage) {
		return authzadmin.View{}, authz.ErrDenied
	}
	return view, nil
}

// removePublisher removes both publishing roles in one revision. Managers can
// maintain these specific assignments without editing the organization catalog.
func removePublisher(ctx context.Context, store *authzadmin.Store, actor session, reportScope string, revision uint64, subject string) error {
	view, err := review(ctx, store, actor)
	if err != nil {
		return err
	}
	if view.Scope() != reportScope || view.Revision() != revision {
		return authz.ErrConflict
	}
	_, err = store.Apply(ctx, view.Scope(), actor.user, view.Revision(), authzadmin.Remove(subject, publisher, lead))
	return err
}

// publishRule checks the loaded draft and fresh grants before publication.
// A publisher may only approve another author's work in the selected organization.
func publishRule(store *authzadmin.Store, actor session) authz.Rule[article] {
	resolve := func(context.Context) (session, bool) { return actor, actor.user != "" && actor.org != "" }
	return authz.Bind(resolve, func(ctx context.Context, s session, draft article) error {
		if draft.org != s.org {
			return authz.ErrHidden
		}
		if draft.author == s.user {
			return authz.ErrDenied
		}
		grants, err := store.Grants(ctx, s.org, s.user)
		if err != nil {
			return err
		}
		return grants.Require(publish)
	})
}
