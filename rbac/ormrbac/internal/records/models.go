// Package records maps the existing revisioned SQL schema for native ORM queries.
package records

// Revision maps authz_revisions.
//
//orm:columns
type Revision struct {
	ScopeKey string
	Revision int64
	Payload  []byte
}

// TableName identifies the logical table before prefix routing.
func (Revision) TableName() string { return "authz_revisions" }

// Audit maps authz_audit_log.
type Audit struct {
	ScopeKey  string
	Revision  int64
	Actor     string
	ChangedAt int64
}

// TableName identifies the logical table before prefix routing.
func (Audit) TableName() string { return "authz_audit_log" }

// Role maps authz_roles.
type Role struct {
	ScopeKey    string
	Revision    int64
	RoleKey     string
	EndRevision *int64
}

// TableName identifies the logical table before prefix routing.
func (Role) TableName() string { return "authz_roles" }

// Permission maps authz_permissions.
type Permission struct {
	ScopeKey      string
	Revision      int64
	PermissionKey string
	EndRevision   *int64
}

// TableName identifies the logical table before prefix routing.
func (Permission) TableName() string { return "authz_permissions" }

// Grant maps authz_role_permissions.
type Grant struct {
	ScopeKey      string
	Revision      int64
	RoleKey       string
	PermissionKey string
	PositionIndex int64
	EndRevision   *int64
}

// TableName identifies the logical table before prefix routing.
func (Grant) TableName() string { return "authz_role_permissions" }

// Parent maps authz_role_inheritance.
type Parent struct {
	ScopeKey      string
	Revision      int64
	RoleKey       string
	ParentKey     string
	PositionIndex int64
	EndRevision   *int64
}

// TableName identifies the logical table before prefix routing.
func (Parent) TableName() string { return "authz_role_inheritance" }

// Assignment maps authz_subject_roles.
//
//orm:columns
type Assignment struct {
	ScopeKey      string
	Revision      int64
	SubjectKey    string
	RoleKey       string
	PositionIndex int64
	EndRevision   *int64
}

// TableName identifies the logical table before prefix routing.
func (Assignment) TableName() string { return "authz_subject_roles" }
