package authz

import (
	"context"
	"errors"
)

// ErrUnauthenticated indicates the caller has no verified identity.
var ErrUnauthenticated = errors.New("authz: authentication required")

// ErrDenied indicates a policy refused the operation.
var ErrDenied = errors.New("authz: permission denied")

// ErrHidden conceals the existence of the target.
var ErrHidden = errors.New("authz: target not found")

// Rule evaluates a typed target using the actor bound at construction.
// Its callbacks must be safe for concurrent use when the rule is shared.
type Rule[T any] struct {
	check func(context.Context, T) error
}

// Bind adapts a verified identity lookup and a policy method into a reusable rule.
// The resolver reads an existing identity. Perform fallible lookups in the policy.
func Bind[A, T any](resolve func(context.Context) (A, bool), policy func(context.Context, A, T) error) Rule[T] {
	if resolve == nil || policy == nil {
		panic("authz: Bind requires a resolver and policy")
	}
	return Rule[T]{check: func(ctx context.Context, t T) error {
		actor, ok := resolve(ctx)
		if !ok {
			return ErrUnauthenticated
		}
		return policy(ctx, actor, t)
	}}
}

// Require returns nil only on success. Preserve the returned error for enforcement.
func (r Rule[T]) Require(ctx context.Context, target T) error {
	if r.check == nil {
		return errors.New("authz: uninitialized rule")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.check(ctx, target)
}

// Can turns refusals into false for presentation while retaining operational failures.
func (r Rule[T]) Can(ctx context.Context, target T) (bool, error) {
	err := r.Require(ctx, target)
	if Refused(err) {
		return false, nil
	}
	return err == nil, err
}

// Refused reports whether err wraps a refusal through a single chain.
// Joined errors are failures so a refusal cannot mask an outage.
func Refused(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		switch err {
		case ErrDenied, ErrHidden, ErrUnauthenticated:
			return true
		}
	}
	return false
}
