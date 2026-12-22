package authz

import (
	"fmt"
	"testing"
)

// fixture builds equivalent dense masks and sparse reference sets.
func fixture(n, stride int) (Catalog, map[Role]map[Permission]bool, []Role) {
	c := Catalog{Roles: make(map[Role][]Permission)}
	sets := make(map[Role]map[Permission]bool)
	var roles []Role
	for i := range n {
		c.Permissions = append(c.Permissions, Permission(fmt.Sprintf("device:%d", i)))
	}
	for i := range 32 {
		role := Role(fmt.Sprintf("role:%d", i))
		roles = append(roles, role)
		sets[role] = make(map[Permission]bool)
		c.Roles[role] = nil
		for j := i % stride; j < n; j += stride {
			p := c.Permissions[j]
			c.Roles[role] = append(c.Roles[role], p)
			sets[role][p] = true
		}
	}
	return c, sets, roles
}

// BenchmarkLookup compares identical queries against sets and snapshots.
func BenchmarkLookup(b *testing.B) {
	for _, n := range []int{8, 256, 4096} {
		for _, stride := range []int{2, 32} {
			c, sets, roles := fixture(n, stride)
			a, err := New(c)
			if err != nil {
				b.Fatal(err)
			}
			prefix := fmt.Sprintf("keys=%d/stride=%d", n, stride)
			for _, count := range []int{0, 1, 3, 32} {
				for _, p := range []Permission{"device:0", "device:2", "device:7", "missing"} {
					group := roles[:count]
					check := func() bool {
						for _, role := range group {
							if sets[role][p] {
								return true
							}
						}
						return false
					}
					want := check()
					name := fmt.Sprintf("%s/roles=%d/%s", prefix, count, p)
					b.Run(name+"/bits", func(b *testing.B) {
						for b.Loop() {
							if a.Allows(group, p) != want {
								b.Fatal("mismatch")
							}
						}
					})
					b.Run(name+"/sets", func(b *testing.B) {
						for b.Loop() {
							if check() != want {
								b.Fatal("mismatch")
							}
						}
					})
				}
			}
			b.Run(prefix+"/publish", func(b *testing.B) {
				for b.Loop() {
					if err := a.Replace(a.Snapshot().Revision(), c); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkParallel measures readers while an editor publishes new snapshots.
func BenchmarkParallel(b *testing.B) {
	c, _, roles := fixture(256, 32)
	a, _ := New(c)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if err := a.Replace(a.Snapshot().Revision(), c); err != nil {
					b.Error(err)
					return
				}
			}
		}
	}()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !a.Allows(roles[:3], "device:2") {
				b.Error("grant lost")
				return
			}
		}
	})
	close(stop)
	<-done
}

// BenchmarkResolvedGrants separates permission checks from the cost of exporting a list for a UI.
func BenchmarkResolvedGrants(b *testing.B) {
	for _, size := range []int{8, 256, 4096} {
		c, _, roles := fixture(size, 2)
		a, err := New(c)
		if err != nil {
			b.Fatal(err)
		}
		s := a.Snapshot()
		for _, n := range []int{1, 3} {
			b.Run(fmt.Sprintf("keys=%d/roles=%d", size, n), func(b *testing.B) {
				for b.Loop() {
					g := s.Grants(roles[:n]...)
					if !g.Can("device:0") || g.Can("missing") {
						b.Fatal("unexpected permission")
					}
				}
			})
		}
	}
}
