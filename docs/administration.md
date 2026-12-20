# Managing roles by organization

Use [rbac](../rbac) for scopes whose roles or assignments change at runtime. A scope groups one role graph and its members under a case-sensitive key. For fixed roles, build an `authz.Access` once at startup and keep membership in your application.

## Move from authzadmin

Change imports from `github.com/goforj/authz/authzadmin` to `github.com/goforj/authz/rbac` when convenient. The old package aliases the same stores, views and changes. The SQL schema, revision numbers and history stay in place. Use the same dialect and prefix when switching to [ormrbac](../rbac/ormrbac). Follow the snapshot upgrade below only for installations still using the older snapshot format.

## Single edits and batches

For an independently authorized job, bind the scope and actor once with `roles := store.Scope("north").As("provisioner")`. Call `roles.CreateRole`, `Grant`, `Revoke`, `Inherit`, `Detach`, `Assign`, `Remove` or `DeleteRole` with a context and the arguments shown below. Each call reads current state and attempts one commit. Earlier calls remain committed if a later one fails. See the [scoped example](../examples/scoped/main.go).

Use `Store.Apply` when several changes must succeed together or a permission check depends on the revision you read.

## Authorize an edit

1. Resolve the actor and organization from trusted application data. Call `store.Read(ctx, scope)`. A new scope starts empty at revision zero. Reserve the first edit for trusted provisioning code.
2. Check the editor's authority against this view. Check the target member, allowed permission keys and the grants an editor may delegate, including through inheritance. Restrict edits to privileged roles and self-assignment. The actor passed to `Apply` records attribution only.
3. Pass the checked view's `Revision()` to `Apply` with the ordered changes. If you display an edit form, reject a stale form revision before applying it. On `authz.ErrConflict`, reload and repeat authorization. If the connection fails during commit, the database may already have saved the edit. Inspect the attempted revision with `At` and compare the actor and resulting state before deciding whether to retry.

[Run the memory example](../examples/management/main.go) with `go -C examples/management run .`.

| Change | Effect |
| --- | --- |
| `Create`, `Delete` | Create a unique role or delete an unreferenced one. Remove assignments and detach child roles first. |
| `Grant`, `Revoke` | Edit direct permissions. Another assigned role or parent can still supply a revoked permission. |
| `Inherit`, `Detach` | Edit the child's parents. Create referenced roles first. A cycle in the final graph rejects the whole batch. |
| `Assign`, `Remove` | Edit a member's direct roles in this scope. Removing the last assignment leaves the member with no grants. |

Every accepted batch creates a revision, even if effective permissions stay the same. Use `View.Direct` to populate an editor. `Catalog` returns effective grants with the permission list sorted in the same order as `Permissions`. It flattens the graph and loses the distinction between direct and inherited grants. `Roles` returns direct assignments. Use `Allows`, `Grants` and `Explain` on the same view for consistent results within an operation.

## Access reports

Use `store.Read(ctx, scope)` once, then check the reader's authority on the returned view before disclosing membership. Each query uses that revision and returns a sorted, independent slice. Use `At` to answer the same questions about a past revision after authorizing the reader against current data.

| Question | Call |
| --- | --- |
| Which roles exist, including empty roles? | `view.RoleNames()` |
| Which permissions does at least one role grant? | `view.Permissions()` |
| Who has at least one assignment? | `view.Subjects()` |
| Who holds this role directly? | `view.SubjectsWithRole(role)` |
| Which roles grant this permission, including through parents? | `view.RolesWithPermission(permission)` |
| Who receives this grant through any assigned role? | `view.SubjectsWithPermission(permission)` |

Each subject appears once even when several roles grant access. Use `view.Explain(subject, permission)` to see one path. Check record-specific policies separately. For example, the [publishing service](../examples/saas/service.go) prevents authors from approving their own drafts.

A known role or permission with no matching members produces an empty result and a nil error. Use `errors.Is` to detect `authz.ErrUnknownRole` or `authz.ErrUnknownPermission`. Revoking the last direct grant removes a managed permission from the index. For static catalogs, `access.Snapshot()` also exposes `RoleNames`, `Permissions` and `RolesWithPermission`. Explicitly declared permissions stay listed even without grants.

Include both `view.Scope()` and `view.Revision()` when submitting an edit from a report. Compare both with a fresh, authorized view. Two organizations can have the same revision number.

Subject lookups by role or permission scan the view's membership and sort the matches in memory. They perform no additional SQL queries. Use `Store.Grants` for a single member. Benchmark a loaded view with `go test -run '^$' -bench BenchmarkSubjectsWithPermission -benchmem ./rbac`. The benchmark selects one in ten subjects at three sizes up to 100,000 members.

## Storage and history

`NewMemory()` retains all revisions for the lifetime of the store. For durable history, open a Go `database/sql` pool with your driver, then call `NewSQL(db, dialect)`. Choose `SQLite`, `MySQL` (InnoDB) or `Postgres`. The application owns the pool. The [SQLite program](../examples/integrations/persistence/main.go) uses a temporary in-memory database. Use a file for persistence across restarts.

Run `store.Migrate(ctx)` with a deployment account before serving traffic. The runtime account needs SELECT and INSERT, plus UPDATE on the five relationship and catalog tables. Use `rbac.NewSQLWithPrefix(db, rbac.Postgres, "billing_")` for a separate set of tables. The prefix replaces `authz_` and must match `[a-z][a-z0-9_]{0,39}`. Use a separate cache namespace per database and prefix.

| Default table | Contents |
| --- | --- |
| `authz_revisions` | Unique scope and revision pairs, with a format marker for new writes |
| `authz_audit_log` | Actor and UTC writer timestamp in milliseconds for each revision |
| `authz_roles` | Role names |
| `authz_permissions` | Permission names in use by at least one role |
| `authz_role_permissions` | Direct grants |
| `authz_role_inheritance` | Child and parent roles |
| `authz_subject_roles` | Direct member assignments |

One SQL transaction claims the next revision, appends audit metadata and changes the affected rows. The driver must report affected row counts. Each update must close one active row. The ORM adapter groups inserts by table and verifies the number of rows in each batch. If a trigger skips a write, the store rolls back the entire edit. A row is active at revision R when `revision <= R` and `end_revision` is null or greater than R. Removing a grant closes its interval. Granting it again starts another interval. Relationship rows also preserve declaration order.

Use `At(ctx, scope, revision)` to inspect history and compare adjacent views. Order edits by revision because writer clocks can differ. Restrict access to history and use current data for live authorization. Database administrators can modify records.

History has no automatic cleanup. Memory stores keep complete snapshots with a 4 MiB encoded limit per revision. SQL stores keep incremental history. SQL reads vary by operation.

| Operation | Data loaded |
| --- | --- |
| Scoped `CreateRole`, `Grant`, `Revoke`, `Inherit`, `Detach` | Role graph only |
| `Store.Grants`, scoped `Assign` and `Remove` | Role graph and the specified member's assignments |
| `Read`, `At`, `Apply` and scoped `DeleteRole` | Role graph and all assignments, including the references checked before deletion |

Run `go -C examples/integrations test -run '^$' -bench BenchmarkRoleEdit -benchtime=20x -benchmem ./administration` to measure scoped SQLite permission edits at 10, 1,000 and 10,000 members. The fixed iteration count keeps revision history comparable across runs.

For edits that share a transaction with other application tables, see the [application-owned schema](../examples/integrations/administration/service.go).

## Upgrading snapshot storage

1. Back up the database and stop all processes using the old schema. Keep the original `authz_` prefix. Changing it creates a separate empty store.
2. Run `Migrate` once with a single migration worker. It creates missing tables and imports each legacy snapshot in revision order. The old payloads remain intact. If migration fails, correct the underlying issue and rerun it. Completed revisions have an audit row and are skipped.
3. Compare current and historical views for representative scopes before resuming traffic. Start only upgraded processes. New revision markers cannot be decoded by the previous binary. To roll back after new writes, reconcile those writes before restoring the backup and rotate the cache namespace.

## Shared reads

Call `cached, err := store.WithCache(cacheStore, namespace, ttl)` once during setup. Check the error, then use `cached.Grants(ctx, scope, subject)` in requests and workers. The returned store shares the original history and writes. Only its `Grants` method uses the configured cache. You still own the cache client. If you already have a directory, `store.CachedGrants(ctx, directory, scope, subject)` uses that directory for one lookup.

`WithCache` uses up to 65,536 slots per namespace across all tenants and revisions. A different key in a slot causes a miss. A delayed writer can evict a newer entry, but the reader compares the full key before accepting it. Entries from earlier versions expire normally. An explicitly supplied `CachedGrants` directory keeps its existing revision keys and needs its own capacity or eviction policy.

Each `NewMemory()` store starts its own history at revision zero. Its cached grants are private to that instance, even if the cache survives a restart. A new store ignores entries from older instances and earlier library versions. Those entries expire normally. A direct `Directory.PutGrants` call with the plain scope key cannot seed these private entries.

For shared authorization across processes, connect each process to the same SQL database and table prefix, then use the same cache namespace. Redis alone cannot synchronize independent in-memory histories.

Both cached lookup methods read the latest revision from the authoritative store and look up the member at that revision in an `authzcache.Directory`. Only an exact `authzcache.ErrMiss` loads that revision and caches its grants. Wrapped and joined errors stop the lookup.

Concurrent misses on one store and directory share a fill per scope, subject and revision. A waiting caller can cancel independently. If cancellation occurs while a driver publishes a cache entry, the entry can remain valid for other requests. The canceled caller receives no grants. If the shared fill fails, waiters receive the error. If the loader panics, its caller sees the panic and waiters receive an error. Both cached and uncached lookups discard results when they observe cancellation. Other processes can fill the same immutable revision independently.

Use a trusted cache and a separate namespace for each deployment and database. Rotate the namespace after restoring a backup. Never reuse a revision for different state in the same namespace.

Use the primary database for revision reads. Replica lag can delay revocations. An operation that already read the old revision can finish with those grants. Recheck at the write boundary when the action requires stronger ordering. Stop on a database or cache error. For a deliberate cache bypass, read a fresh view from the authoritative store.

## Comparing lookup costs

Run `go -C examples/integrations test -run '^$' -bench BenchmarkGrants -benchmem ./administration` to compare a pinned check, direct SQLite reads and warm memory cache hits with 1,000 members. Set `AUTHZ_EXAMPLE_REDIS` to include warm Redis hits. The pinned benchmark excludes loading the view. Both cache cases include the revision query. A network round trip can cost more than querying local SQLite. Measure with your deployment's database and cache before choosing a store.

## Database tests

Run `go -C examples/integrations test -race -count=1 -v -run '^TestStores$' ./administration` with Go 1.27, cgo and a C compiler. The [store tests](../examples/integrations/administration/stores_test.go) always exercise memory and SQLite. Supply disposable databases for the other cases.

The [history comparison](../examples/integrations/administration/history_test.go) replays 128 revisions on each SQL engine and compares every revision with an independent memory store. It checks direct assignments, inheritance, grant paths and case-sensitive member IDs. The tests create tables and leave test revisions in the default schema. Migration tests create and drop their own prefixed tables.

| Environment variable | Value |
| --- | --- |
| `AUTHZ_MYSQL_DSN` | A go-sql-driver/mysql DSN for a MySQL 8 database |
| `AUTHZ_POSTGRES_DSN` | A pgx connection string for PostgreSQL |
| `AUTHZ_EXAMPLE_REDIS` | A Redis host and port for shared cache tests |
