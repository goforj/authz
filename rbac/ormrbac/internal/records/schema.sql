CREATE TABLE authz_revisions (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  payload BLOB NOT NULL,
  PRIMARY KEY (scope_key, revision)
);
CREATE TABLE authz_audit_log (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  actor TEXT NOT NULL,
  changed_at BIGINT NOT NULL,
  PRIMARY KEY (scope_key, revision)
);
CREATE TABLE authz_roles (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  role_key TEXT NOT NULL,
  end_revision BIGINT,
  PRIMARY KEY (scope_key, role_key, revision)
);
CREATE TABLE authz_permissions (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  permission_key TEXT NOT NULL,
  end_revision BIGINT,
  PRIMARY KEY (scope_key, permission_key, revision)
);
CREATE TABLE authz_role_permissions (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  role_key TEXT NOT NULL,
  permission_key TEXT NOT NULL,
  position_index BIGINT NOT NULL,
  end_revision BIGINT,
  PRIMARY KEY (scope_key, role_key, permission_key, revision)
);
CREATE TABLE authz_role_inheritance (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  role_key TEXT NOT NULL,
  parent_key TEXT NOT NULL,
  position_index BIGINT NOT NULL,
  end_revision BIGINT,
  PRIMARY KEY (scope_key, role_key, parent_key, revision)
);
CREATE TABLE authz_subject_roles (
  scope_key TEXT NOT NULL,
  revision BIGINT NOT NULL,
  subject_key TEXT NOT NULL,
  role_key TEXT NOT NULL,
  position_index BIGINT NOT NULL,
  end_revision BIGINT,
  PRIMARY KEY (scope_key, subject_key, role_key, revision)
);
