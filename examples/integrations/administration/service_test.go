package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzcache"
	"github.com/redis/go-redis/v9"
	"goforj.dev/cache"
	"goforj.dev/cache/driver/rediscache"
)

// openService gives each process its own connection to the same authoritative database.
func openService(t *testing.T, path string, store authzcache.Store, namespace string) service {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?_txlock=immediate&_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	d, err := authzcache.New(store, namespace, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return service{db, d}
}

// TestAdministration checks both denied edits and the resulting data seen by readers.
func TestAdministration(t *testing.T) {
	ctx := context.Background()
	s := openService(t, filepath.Join(t.TempDir(), "app.db"), cache.NewMemoryStore(ctx), "local")
	if err := s.seed(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		actor string
		edit  change
	}{
		{"pat", change{member: "pat", roles: []authz.Role{"operator"}}},
		{"bob", change{role: "operator"}},
		{"pat", change{role: "manager"}},
		{"pat", change{role: "auditor"}},
		{"pat", change{member: "kim"}},
		{"pat", change{member: "bob", roles: []authz.Role{"manager"}}},
		{"pat", change{member: "bob", roles: []authz.Role{"unknown"}}},
		{"pat", change{role: "operator", permissions: []authz.Permission{"manage"}}},
		{"pat", change{role: "operator", member: "bob"}},
	} {
		if err := s.edit(ctx, "north", tc.actor, 1, tc.edit); !errors.Is(err, authz.ErrDenied) {
			t.Fatal(tc, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;"); err != nil {
		t.Fatal(err)
	}
	if err := s.edit(ctx, "north", "pat", 1, change{member: "alice"}); err == nil {
		t.Fatal("missing audit")
	}
	check(t, s, "north", "alice", true)
	check(t, s, "south", "alice", false)
	if _, err := s.db.ExecContext(ctx, "DROP TRIGGER fail"); err != nil {
		t.Fatal(err)
	}
	if err := s.edit(ctx, "north", "pat", 1, change{role: "technician", permissions: []authz.Permission{"rename"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.edit(ctx, "north", "pat", 2, change{member: "bob", roles: []authz.Role{"technician"}}); err != nil {
		t.Fatal(err)
	}
	check(t, s, "north", "bob", true)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- s.edit(ctx, "north", "pat", 3, change{member: "bob"}) }()
	}
	first, second := <-results, <-results
	if !(first == nil && second == authz.ErrConflict || second == nil && first == authz.ErrConflict) {
		t.Fatal(first, second)
	}
	check(t, s, "north", "bob", false)
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit WHERE actor='pat' AND organization='north'").Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
}

// check uses the same application entry point on a cache hit or miss.
func check(t *testing.T, s service, scope, user string, want bool) {
	t.Helper()
	g, err := s.resolve(context.Background(), scope, user)
	if err != nil || g.Allows("rename") != want {
		t.Fatal(scope, user, g, err)
	}
}

// TestReplica checks a revocation through a separate process with no notification channel.
func TestReplica(t *testing.T) {
	addr := os.Getenv("AUTHZ_EXAMPLE_REDIS")
	if addr == "" {
		t.Skip("set AUTHZ_EXAMPLE_REDIS to run the cross-process check")
	}
	ctx := context.Background()
	client := redis.NewClient(&redis.Options{Addr: addr})
	defer client.Close()
	store := rediscache.New(rediscache.Config{Client: client})
	if db := os.Getenv("AUTHZ_CHILD_DB"); db != "" {
		reader := openService(t, db, store, os.Getenv("AUTHZ_CHILD_KEY"))
		check(t, reader, "north", "alice", os.Getenv("AUTHZ_CHILD_EXPECT") == "true")
		return
	}
	db := filepath.Join(t.TempDir(), "shared.db")
	ns := fmt.Sprintf("replica-%d", time.Now().UnixNano())
	s := openService(t, db, store, ns)
	if err := s.seed(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := s.resolve(ctx, "north", "alice")
	if err != nil {
		t.Fatal(err)
	}
	read := func(want bool) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReplica$")
		cmd.Env = append(os.Environ(), "AUTHZ_CHILD_DB="+db, "AUTHZ_CHILD_KEY="+ns, fmt.Sprintf("AUTHZ_CHILD_EXPECT=%t", want))
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
	}
	read(true)
	if err := s.edit(ctx, "north", "pat", 1, change{member: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := s.directory.PutGrants(ctx, "north", "alice", 1, old); err != nil {
		t.Fatal(err)
	}
	read(false)
	check(t, s, "north", "alice", false)
}

// TestSkippedAudit requires a real audit row before the organization update can commit.
func TestSkippedAudit(t *testing.T) {
	ctx := context.Background()
	s := openService(t, filepath.Join(t.TempDir(), "audit.db"), cache.NewMemoryStore(ctx), "audit")
	if err := s.seed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER skip_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(IGNORE); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.edit(ctx, "north", "pat", 1, change{member: "alice"}); err == nil {
		t.Error("edit succeeded without an audit entry")
	}
	check(t, s, "north", "alice", true)
}
