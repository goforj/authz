package authz_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/goforj/authz"
)

// TestResource checks exact names, ambiguous components and the byte limit.
func TestResource(t *testing.T) {
	const devices authz.Resource = "devices"
	const read authz.Permission = "devices.read"
	if devices.Permission("read") != read || devices.Permission("Read") == read {
		t.Fatal("key changed")
	}
	for _, tc := range []struct {
		resource authz.Resource
		action   string
	}{
		{"", "read"}, {devices, ""}, {"a.b", "read"}, {devices, "a.b"}, {" devices", "read"}, {devices, "read "},
		{"a\x00b", "read"}, {devices, "\xff"}, {devices, strings.Repeat("é", 125)},
	} {
		key := tc.resource.Permission(tc.action)
		if key != "" {
			t.Fatal("invalid name", tc, key)
		}
		if _, err := authz.NewRoles(authz.Role("r").Can(key)); err == nil {
			t.Fatal("registered invalid key")
		}
	}
	if key := devices.Permission(strings.Repeat("é", 124)); len(key) != 256 {
		t.Fatal(len(key))
	}
}

// TestStrictChecks checks unknown names, ordinary denials and pinned revisions.
func TestStrictChecks(t *testing.T) {
	const viewer authz.Role = "viewer"
	const read authz.Permission = "device:read"
	const edit authz.Permission = "device:edit"
	a, err := authz.New(authz.Catalog{Permissions: []authz.Permission{read, edit}, Roles: map[authz.Role][]authz.Permission{viewer: {read}, "empty": nil}})
	if err != nil {
		t.Fatal(err)
	}
	s := a.Snapshot()
	if err := s.ValidatePermissions(edit, read, read); err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateRoles(viewer, "empty"); err != nil {
		t.Fatal(err)
	}
	if err := s.ValidatePermissions(read, "bad"); !errors.Is(err, authz.ErrUnknownPermission) || !strings.Contains(err.Error(), `"bad"`) {
		t.Fatal(err)
	}
	if err := s.ValidateRoles(viewer, "bad"); !errors.Is(err, authz.ErrUnknownRole) || !strings.Contains(err.Error(), `"bad"`) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		roles   []authz.Role
		key     authz.Permission
		allowed bool
		problem error
	}{
		{[]authz.Role{viewer}, read, true, nil}, {nil, read, false, nil}, {[]authz.Role{viewer}, edit, false, nil},
		{[]authz.Role{viewer, "bad"}, read, false, authz.ErrUnknownRole},
		{[]authz.Role{viewer}, "device.read", false, authz.ErrUnknownPermission},
		{[]authz.Role{"bad"}, "unknown", false, authz.ErrUnknownPermission},
	} {
		ok, err := a.Check(tc.roles, tc.key)
		if ok != tc.allowed || !errors.Is(err, tc.problem) || authz.Refused(err) {
			t.Fatal(tc, ok, err)
		}
	}
	if !a.Allows([]authz.Role{viewer, "bad"}, read) || a.Allows([]authz.Role{viewer}, "bad") {
		t.Fatal("ordinary checks changed")
	}
	if err := a.ReplaceRoles(s.Revision(), viewer.Can(edit)); err != nil {
		t.Fatal(err)
	}
	if err := a.Snapshot().ValidatePermissions(read); !errors.Is(err, authz.ErrUnknownPermission) {
		t.Fatal(err)
	}
	if err := s.ValidatePermissions(read); err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(500, func() {
		if ok, err := s.Check([]authz.Role{viewer}, read); !ok || err != nil {
			panic("denied")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}
