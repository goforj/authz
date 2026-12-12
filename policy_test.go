package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestCompose exercises plain Go functions with type inference and short circuiting.
func TestCompose(t *testing.T) {
	ctx := context.Background()
	first := Deny("not owner")
	if !errors.Is(first, ErrDenied) || !Refused(first) {
		t.Fatal(first)
	}
	allow := func(context.Context, int, string) error { return nil }
	refuse := func(context.Context, int, string) error { return first }
	fail := func(context.Context, int, string) error { t.Fatal("unexpected policy call"); return nil }
	if err := All(allow, refuse, fail)(ctx, 1, "a"); err != first {
		t.Fatal(err)
	}
	if err := Any(refuse, allow, fail)(ctx, 1, "a"); err != nil {
		t.Fatal(err)
	}
	if err := Any(refuse, refuse)(ctx, 1, "a"); err != first {
		t.Fatal(err)
	}
	if err := Not(allow)(ctx, 1, "a"); err != ErrDenied {
		t.Fatal(err)
	}
	checks := []Policy[int, string]{allow, Not(refuse)}
	both := All(checks...)
	checks[0] = fail
	if err := both(ctx, 1, "a"); err != nil {
		t.Fatal(err)
	}
	for _, problem := range []error{ErrHidden, ErrUnauthenticated, context.Canceled, errors.Join(ErrDenied, context.DeadlineExceeded), fmt.Errorf("hidden: %w", ErrHidden)} {
		stop := func(context.Context, int, string) error { return problem }
		for _, check := range []Policy[int, string]{Any(refuse, stop, fail), Not(stop), All(stop, fail)} {
			if err := check(ctx, 1, "a"); err != problem {
				t.Fatal("lost failure", err)
			}
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, check := range []Policy[int, string]{All(fail), Any(fail), Not(fail)} {
		if err := check(canceled, 1, "a"); err != context.Canceled {
			t.Fatal(err)
		}
	}
}

// TestEmptyPolicy rejects ambiguous rules during wiring.
func TestEmptyPolicy(t *testing.T) {
	for _, build := range []func(){func() { All[int, int]() }, func() { Any[int, int]() }, func() { All[int, int](nil) }, func() { Any[int, int](nil) }, func() { Not[int, int](nil) }} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected panic")
				}
			}()
			build()
		}()
	}
}

// TestCanMany verifies one lookup, ordered outcomes and no partial results.
func TestCanMany(t *testing.T) {
	ctx := context.Background()
	calls := 0
	signedIn := true
	resolve := func(context.Context) (int, bool) { calls++; return 1, signedIn }
	r := Bind(resolve, func(_ context.Context, _ int, e error) error { return e })
	if got, err := r.CanMany(ctx, nil); got != nil || err != nil || calls != 0 {
		t.Fatal(got, err, calls)
	}
	got, err := r.CanMany(ctx, []error{nil, Deny("owner"), ErrHidden, nil})
	if err != nil || calls != 1 || !slices.Equal(got, []bool{true, false, false, true}) {
		t.Fatal(got, err, calls)
	}
	if got, err := r.CanMany(ctx, []error{nil, context.DeadlineExceeded}); got != nil || err != context.DeadlineExceeded {
		t.Fatal(got, err)
	}
	signedIn = false
	if got, err := r.CanMany(ctx, []error{nil, nil}); err != nil || !slices.Equal(got, []bool{false, false}) {
		t.Fatal(got, err)
	}
	var zero Rule[int]
	if _, err := zero.CanMany(ctx, []int{1}); err == nil {
		t.Fatal("missing rule")
	}
	signedIn = true
	canceled, cancel := context.WithCancel(ctx)
	stop := Bind(resolve, func(context.Context, int, int) error { cancel(); return nil })
	if got, err := stop.CanMany(canceled, []int{1, 2}); got != nil || err != context.Canceled {
		t.Fatal(got, err)
	}
	if _, err := stop.CanMany(canceled, nil); err != context.Canceled {
		t.Fatal(err)
	}
}

// TestCanceledDecision prevents a final callback from approving a canceled operation.
func TestCanceledDecision(t *testing.T) {
	resolve := func(context.Context) (int, bool) { return 1, true }
	for _, name := range []string{"all", "any", "not", "single", "batch", "resolver"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			permit := func(context.Context, int, int) error { cancel(); return nil }
			var err error
			switch name {
			case "all":
				err = All(permit)(ctx, 1, 2)
			case "any":
				err = Any(permit)(ctx, 1, 2)
			case "not":
				err = Not(func(context.Context, int, int) error { cancel(); return ErrDenied })(ctx, 1, 2)
			case "single":
				err = Bind(resolve, permit).Require(ctx, 2)
			case "batch":
				var got []bool
				got, err = Bind(resolve, permit).CanMany(ctx, []int{2})
				if got != nil {
					t.Errorf("published batch %v", got)
				}
			case "resolver":
				err = Bind(func(context.Context) (int, bool) { cancel(); return 1, true }, func(context.Context, int, int) error { t.Error("policy ran after cancellation"); return nil }).Require(ctx, 2)
			}
			if err != context.Canceled {
				t.Fatalf("expected cancellation, got %v", err)
			}
		})
	}
}

// TestCanceledFailure keeps the original infrastructure error for diagnosis.
func TestCanceledFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failure := errors.Join(ErrDenied, errors.New("lookup failed"))
	check := Not(func(context.Context, int, int) error { cancel(); return failure })
	if err := check(ctx, 1, 2); err != failure {
		t.Fatal(err)
	}
}
