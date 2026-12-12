package authz

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// TestRule covers refusals, failures and missing context.
func TestRule(t *testing.T) {
	ctx := context.Background()
	resolve := func(context.Context) (int, bool) { return 7, true }
	policy := func(_ context.Context, id int, target error) error {
		if id != 7 {
			t.Fatal(id)
		}
		return target
	}
	r := Bind(resolve, policy)
	if ok, err := r.Can(ctx, nil); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for _, denial := range []error{ErrDenied, ErrHidden, ErrUnauthenticated} {
		if ok, err := r.Can(ctx, fmt.Errorf("policy: %w", denial)); ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	failure := errors.Join(ErrDenied, context.DeadlineExceeded)
	if ok, err := r.Can(ctx, failure); ok || err != failure {
		t.Fatal("masked failure")
	}
	if Bind(func(context.Context) (int, bool) { return 0, false }, policy).Require(ctx, nil) != ErrUnauthenticated {
		t.Fatal("guest")
	}
	var zero Rule[int]
	if zero.Require(ctx, 1) == nil {
		t.Fatal("zero rule")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if r.Require(canceled, nil) != context.Canceled {
		t.Fatal("cancellation")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("nil policy")
		}
	}()
	Bind[int, int](resolve, nil)
}

// TestCanceledGuest prevents resolver cancellation from looking like an ordinary guest.
func TestCanceledGuest(t *testing.T) {
	for _, batch := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		rule := Bind(func(context.Context) (int, bool) { cancel(); return 0, false }, func(context.Context, int, int) error { t.Fatal("unexpected policy"); return nil })
		if batch {
			if got, err := rule.CanMany(ctx, []int{1}); err != context.Canceled || got != nil {
				t.Errorf("batch: %v %v", got, err)
			}
		} else if ok, err := rule.Can(ctx, 1); ok || err != context.Canceled {
			t.Errorf("single: %v %v", ok, err)
		}
		cancel()
	}
}
