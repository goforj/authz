package authz

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// sample builds disjoint revisions so torn reads are observable.
func sample(p Permission) Catalog {
	return Catalog{[]Permission{"read", "write"}, map[Role][]Permission{"staff": {p, p}}}
}

// TestCatalog checks validation, immutable inputs and revision conflicts.
func TestCatalog(t *testing.T) {
	var empty Access
	roles := []Role{"missing", "staff"}
	if empty.Allows(roles, "read") || empty.Replace(0, Catalog{}) != ErrConflict {
		t.Fatal("zero reader")
	}
	for _, bad := range []Catalog{
		{Permissions: make([]Permission, 16385)},
		{Permissions: []Permission{"x", "x"}},
		{Roles: map[Role][]Permission{"": nil}}, sample("other"),
	} {
		if _, err := New(bad); err == nil {
			t.Fatal("accepted invalid catalog")
		}
	}
	for _, bad := range []Permission{"", " x", "x ", "x\ny", "\xff", Permission(strings.Repeat("x", 257))} {
		if _, err := New(Catalog{Permissions: []Permission{bad}}); err == nil {
			t.Fatal("invalid key")
		}
	}
	c := sample("read")
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Permissions[0] = "x"
	c.Roles["staff"][0] = "write"
	old := a.Snapshot()
	if !old.Allows(roles, "read") || a.Allows(roles, "write") || a.Allows(roles, "unknown") || a.Allows(nil, "read") {
		t.Fatal("input alias or unexpected allow")
	}
	if a.Replace(1, sample("unknown")) == nil || a.Snapshot().Revision() != old.Revision() {
		t.Fatal("failed update published")
	}
	if err := a.Replace(old.Revision(), sample("write")); err != nil {
		t.Fatal(err)
	}
	if a.Replace(1, Catalog{}) != ErrConflict || a.Allows(roles, "read") || !old.Allows(roles, "read") {
		t.Fatal("revision mismatch")
	}
	if err := a.Replace(2, Catalog{}); err != nil || a.Allows(roles, "write") {
		t.Fatal("clear", err)
	}
}

// TestConcurrentEdits requires exactly one writer to win each revision.
func TestConcurrentEdits(t *testing.T) {
	a, _ := New(sample("read"))
	roles := []Role{"staff"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5000 {
				s := a.Snapshot()
				if s.Allows(roles, "read") == s.Allows(roles, "write") {
					t.Error("torn revision")
					return
				}
			}
		}()
	}
	for range 100 {
		v := a.Snapshot().Revision()
		results := make(chan error, 8)
		for i := range 8 {
			go func() { results <- a.Replace(v, sample([]Permission{"read", "write"}[i%2])) }()
		}
		wins := 0
		for range 8 {
			if err := <-results; err == nil {
				wins++
			} else if !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
		}
		if wins != 1 {
			t.Fatal(wins)
		}
	}
	wg.Wait()
}

// FuzzGrants compares bit lookup with linear membership across word boundaries.
func FuzzGrants(f *testing.F) {
	for _, n := range []int{0, 1, 63, 64, 65, 127, 128, 129, 255} {
		f.Add(uint8(n), []byte{0, 63, 64, 127, 128, 200})
	}
	f.Fuzz(func(t *testing.T, n uint8, ids []byte) {
		if len(ids) > 512 {
			return
		}
		c := Catalog{Roles: map[Role][]Permission{}}
		for i := range int(n) {
			c.Permissions = append(c.Permissions, Permission(fmt.Sprint(i)))
		}
		for _, i := range ids {
			if i < n {
				c.Roles["r"] = append(c.Roles["r"], c.Permissions[i])
			}
		}
		a, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range c.Permissions {
			if a.Allows([]Role{"r"}, p) != slices.Contains(c.Roles["r"], p) {
				t.Fatal(p)
			}
		}
	})
}

// TestAllocations protects the ordinary in-memory read path.
func TestAllocations(t *testing.T) {
	a, _ := New(sample("read"))
	if n := testing.AllocsPerRun(1000, func() {
		if !a.Allows([]Role{"staff"}, "read") {
			panic("unexpected denial")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}
