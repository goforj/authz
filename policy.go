package authz

import (
	"context"
	"fmt"
	"slices"
)

// Policy checks a target for a verified actor. Return nil to permit, ErrDenied
// or Deny to refuse, and the original error when a decision cannot be made.
type Policy[A, T any] func(context.Context, A, T) error

// Deny attaches an internal explanation to ErrDenied. Do not include secrets or
// return the error text to clients. The HTTP adapter sends only the status text.
func Deny(reason string) error { return fmt.Errorf("%w: %s", ErrDenied, reason) }

// evaluate checks cancellation on both sides of a callback. In particular,
// a canceled denial must not become a grant through Not. Preserve backend errors.
func evaluate[A, T any](ctx context.Context, check Policy[A, T], a A, t T) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	result := check(ctx, a, t)
	if err := ctx.Err(); err != nil && (result == nil || Refused(result)) {
		return err
	}
	return result
}

// All checks policies in order and stops at the first refusal or failure.
// Put mandatory scope checks before any alternatives. Empty or nil policies panic.
func All[A, T any](policies ...Policy[A, T]) Policy[A, T] {
	checks := checked(policies)
	return func(ctx context.Context, a A, t T) error {
		for _, check := range checks {
			if err := evaluate(ctx, check, a, t); err != nil {
				return err
			}
		}
		return nil
	}
}

// Any stops at the first success. Only an ordinary denial allows the next
// alternative. If all alternatives deny, the first denial is returned.
// Empty or nil policies panic at construction.
func Any[A, T any](policies ...Policy[A, T]) Policy[A, T] {
	checks := checked(policies)
	return func(ctx context.Context, a A, t T) error {
		var first error
		for _, check := range checks {
			err := evaluate(ctx, check, a, t)
			if refusal(err) != ErrDenied {
				return err
			}
			if first == nil {
				first = err
			}
		}
		return first
	}
}

// Not inverts success and ordinary denial only. A hidden target, missing actor,
// cancellation or infrastructure failure never becomes permission.
func Not[A, T any](check Policy[A, T]) Policy[A, T] {
	if check == nil {
		panic("authz: nil policy")
	}
	return func(ctx context.Context, a A, t T) error {
		err := evaluate(ctx, check, a, t)
		if err == nil {
			return ErrDenied
		}
		if refusal(err) == ErrDenied {
			return nil
		}
		return err
	}
}

// checked freezes the caller's policy order and rejects ambiguous configurations.
func checked[A, T any](policies []Policy[A, T]) []Policy[A, T] {
	if len(policies) == 0 {
		panic("authz: expected at least one policy")
	}
	for _, p := range policies {
		if p == nil {
			panic("authz: nil policy")
		}
	}
	return slices.Clone(policies)
}
