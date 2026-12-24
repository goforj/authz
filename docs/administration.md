# Managing roles by organization

Use [rbac](../rbac) for scopes whose roles or assignments change at runtime. A scope groups one role graph and its members under a case-sensitive key. For fixed roles, build an `authz.Access` once at startup and keep membership in your application.

## Move from authzadmin

Version 0.3.0 requires the `rbac` import. This checkout also accepts the published `authzadmin` API. Both packages use the same store and history. To move an application to `rbac`, replace `github.com/goforj/authz/authzadmin` with `github.com/goforj/authz/rbac` and change each `authzadmin.` qualifier to `rbac.`. For example, `authzadmin.NewSQL(db, authzadmin.Postgres)` becomes `rbac.NewSQL(db, rbac.Postgres)`. Run `go test ./...` to find any remaining references.

The `authzadmin:` error prefix changed to `rbac:`. Use `errors.Is(err, rbac.ErrNotFound)` to check for a missing revision without depending on the message.

Keep the same database dialect and table prefix. The package rename requires no database migration. Existing assignments, revision numbers and audit history stay in place. Follow the [snapshot upgrade](#upgrading-snapshot-storage) only if you still use the older snapshot format.

## Single edits and batches

For an independently authorized job, bind the scope and actor once with `roles := store.Scope("north").As("provisioner")`. Call `roles.CreateRole`, `Grant`, `Revoke`, `Inherit`, `Detach`, `Assign`, `Remove` or `DeleteRole` with a context and the arguments shown below. Each call reads current state and attempts one commit. Earlier calls remain committed if a later one fails. See the [scoped example](../examples/scoped/main.go).

Use `store.Scope(scope).As(actor).Apply(ctx, expected, changes...)` for an atomic batch at a checked revision. The SQL and ORM stores read the role graph and the assignments of the members named in the batch. The [role transfer example](../examples/integrations/loading/main.go) removes a role from Alice and gives it to Bob in one revision. Use `Store.Apply` when you also need the full updated view.

## Authorize an edit

1. Resolve the actor and organization from trusted application data. Call `store.Lookup(ctx, scope, actor)` for an individual edit or `store.Read(ctx, scope)` for a complete report. A new scope starts empty at revision zero. Reserve the first edit for trusted provisioning code.
2. Check the operator's grants at this revision. When looking up a target separately, require both revisions to match. Check the target member, allowed permission keys and the grants an editor may delegate, including through inheritance. Restrict edits to privileged roles and self-assignment. The actor passed to `Apply` records attribution only.
3. Pass `member.Revision` to the scoped editor's `Apply` or `view.Revision()` to `Store.Apply` with the ordered changes. If you display an edit form, reject a stale form revision before applying it. On `authz.ErrConflict`, reload and repeat authorization. If the connection fails during commit, the database may already have saved the edit. Inspect the attempted revision with `At` and compare the actor and resulting state before deciding whether to retry.

[Run the memory example](../examples/management/main.go) with `go -C examples/management run .`.

| Change | Effect |
| --- | --- |
| `Create`, `Delete` | Create a unique role or delete an unreferenced one. Remove assignments and detach child roles first. |
| `Grant`, `Revoke` | Edit direct permissions. Another assigned role or parent can still supply a revoked permission. |
| `Inherit`, `Detach` | Edit the child's parents. Create referenced roles first. A cycle in the final graph rejects the whole batch. |
| `Assign`, `Remove` | Edit a member's direct roles in this scope. Removing the last assignment leaves the member with no grants. |

Every accepted batch creates a revision, even if effective permissions stay the same. Use `Member.Direct` or `View.Direct` to inspect the direct grants and parents of a role before delegating it. `Catalog` returns effective grants with the permission list sorted in the same order as `Permissions`. It flattens the graph and loses the distinction between direct and inherited grants. `Roles` returns direct assignments. Use `Allows`, `Grants` and `Explain` on the same view for consistent results within an operation.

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

`NewMemory()` retains all revisions for the lifetime of the store. For durable history, open a Go `database/sql` pool with your driver, then call `NewSQL(db, dialect)`. Choose `SQLite`, `MySQL` (InnoDB) or `Postgres`. The application owns the pool. The [SQLite program](../examples/integrations/persistence/main.go) creates a temporary database file and removes it on exit. In an application, keep the database file across restarts.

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

History has no automatic cleanup. Memory stores keep complete snapshots with a 4 MiB encoded limit per revision. SQL stores keep incremental history. Uncached SQL reads vary by operation.

| Operation | Data loaded |
| --- | --- |
| Scoped `CreateRole`, `Grant`, `Revoke`, `Inherit`, `Detach` | Role graph only |
| `Store.Grants`, `Lookup`, scoped `Assign` and `Remove` | Role graph and the specified member's assignments |
| `Editor.Apply` without a role deletion | Role graph and assignments for up to 500 distinct members per query. Changes run in the order you supplied. |
| `Read`, `At`, `Store.Apply`, scoped `DeleteRole` and `Editor.Apply` with a role deletion | Role graph and all assignments, including the references checked before deletion |

Run `go -C examples/integrations test -run '^$' -bench '^(BenchmarkRoleEdit|BenchmarkBatchEdit)$' -benchtime=20x -benchmem ./administration` to measure SQLite permission edits and two-member role transfers at 10, 1,000 and 10,000 members. The fixed iteration count keeps revision history comparable across runs.

For edits that share a transaction with other application tables, see the [application-owned schema](../examples/integrations/administration/service.go).

A committed SQL or ORM store retains up to 1,024 compiled role graphs. A direct lookup checks the primary revision before reusing a graph and reads only the requested subject's assignments. Rebuild stores after restoring a database and rotate shared cache namespaces before serving requests. A hash collision can evict a graph. The cache checks both the scope and revision before returning a match. An ORM transaction or session with request-specific policy checks reads through its own session.

## Upgrading snapshot storage

1. Back up the database and stop all processes using the old schema. Keep the original `authz_` prefix. Changing it creates a separate empty store.
2. Run `Migrate` once with a single migration worker. It creates missing tables and imports each legacy snapshot in revision order. The old payloads remain intact. If migration fails, correct the underlying issue and rerun it. Completed revisions have an audit row and are skipped.
3. Compare current and historical views for representative scopes before resuming traffic. Start only upgraded processes. New revision markers cannot be decoded by the previous binary. To roll back after new writes, reconcile those writes before restoring the backup and rotate the cache namespace.

## Cache active members

Open your SQL or [ORM store](../rbac/ormrbac) and run migrations first. Build one cached store for the lifetime of the process. The default loads each organization's role graph on first use. An indexed query then reads only the requested member's assignments. A member with no roles also gets a cache entry.

Import `goforj.dev/cache` and `github.com/goforj/authz/rbac`. In the provider that owns the database store, pass the original store as `source`.

```go
roles, err := rbac.NewCached(ctx, source, rbac.CacheConfig{
	Store: cache.NewMemoryStore(ctx),
})
if err != nil {
	return err
}
```

Use `roles` for reads and edits. With a SQL or ORM source, all loading modes commit role definitions, assignments and audit history to the database before publishing the change to the cache. An empty cache recovers from the database. A rolled-back edit never becomes a cached grant.

By default a warm lookup checks the scope's revision on the primary database. When two revision queries for the same scope are already running, later callers share the next query. A request that arrives after a revocation cannot join a query that started before the change.

A new revision from another writer reloads that scope on demand. Concurrent misses on the same store share the role graph load and one assignment query per requested member. If the caller loading an entry cancels, callers that are still waiting can retry. Database and cache failures stop the lookup.

In a request, use `member, err := roles.Lookup(ctx, scope, subject)`. Stop on error. `member.Roles` holds direct assignments, `member.Grants` includes inherited permissions and `member.Revision` pins both. A user can hold a role that grants nothing. For a permission check alone, call `roles.Grants(ctx, scope, subject)` once and use `grants.Require("read")` at the action.

Choose the amount of membership data to keep in memory with `CacheConfig.Load`.

| Mode | First load | Limits |
| --- | --- | --- |
| `rbac.PerUser` (default) | One user on request | Requires `Store`. `MaxUsers` defaults to 65,536 across all scopes and `TTL` to 15 minutes. A full cache evicts the oldest admitted key. |
| `rbac.PerScope` | All assignments in a scope on its first request | Use for small organizations where most members are active. |
| `rbac.OnStartup` | All assignments in the listed scopes during construction | Set `Scopes` to a nonempty list. Lookups outside that list return `rbac.ErrInvalid`. |

For example, preload two small workspaces after their database is ready.

```go
roles, err := rbac.NewCached(ctx, source, rbac.CacheConfig{
	Load:   rbac.OnStartup,
	Scopes: []string{"north", "south"},
})
if err != nil {
	return err
}
```

Bulk modes keep complete assignments in process memory. They ignore `Store` and reject nonzero `MaxUsers` or `TTL`. Each cached store retains at most 4,096 scope graphs. Lazy modes evict the oldest admitted scope when full. `OnStartup` checks the entire list for invalid or duplicate keys before reading the first scope. It accepts up to 4,096 scopes. See [measured memory costs](scale.md).

If `NewCached` returns `rbac.ErrInvalid`, check the source and loading mode before changing the database.

- Pass the original committed store. A transaction, a request-specific ORM session or a store already wrapped by `NewCached` or `WithCache` cannot serve as the source.
- For `PerUser`, supply `Store`, leave `Scopes` empty and use nonnegative `MaxUsers` and `TTL`.
- For `PerScope`, leave `Scopes` empty. For `OnStartup`, supply 1 to 4,096 distinct, valid scope keys. Leave `MaxUsers` and `TTL` at zero for either bulk mode.

### When one store owns every write

Set `SingleWriter: true` with any loading mode only when all edits go through the returned handle. With a memory store, warm lookups then use no SQL. Concurrent editors can share this handle. Edits commit to the database before the store updates the role graph and affected warm assignments. A lookup that overlaps a cache update can reload the scope from the primary. If an edit races with a pending fill for the same member or the update fails, the store discards that scope's cached state. A delayed cache write cannot restore the old permission.

Independent writers include another server, a CLI process, the original `source` and an ORM transaction opened elsewhere. Leave `SingleWriter` off for those deployments. The membership TTL controls retention. It cannot detect a changed role graph or a missing revocation.

If this process owns an outer transaction, wrap its entire lifetime in `roles.Scope(scope).ExternalWrite(func() error { ... })`. Start the transaction inside the callback, use the transaction's store for its own reads and writes, then return after commit or rollback. While the callback runs, other lookups for that scope check the primary. The next lookup after the last callback reloads the scope. This coordination applies only to this handle. See the [provisioning example](../rbac/ormrbac/README.md#share-a-transaction).

`NewCached` gives each handle private entries even when several processes use the same cache service. For shared effective grants use [WithCache](#shared-reads) on the original store instead. Restart cached stores after a database restore. A lookup already in progress can finish at its pinned revision. Reauthorize at the write boundary when concurrent edits matter.

## Shared reads

Call `cached, err := store.WithCache(cacheStore, namespace, ttl)` once during setup. Check the error, then use `cached.Grants(ctx, scope, subject)` in requests and workers. The returned store shares the original history and writes. Only its `Grants` method uses the configured cache. You still own the cache client. If you already have a directory, `store.CachedGrants(ctx, directory, scope, subject)` uses that directory for one lookup.

`WithCache` uses up to 65,536 slots per namespace across all tenants and revisions. A different key in a slot causes a miss. A delayed writer can evict a newer entry, but the reader compares the full key before accepting it. Entries from earlier versions expire normally. An explicitly supplied `CachedGrants` directory keeps its existing revision keys and needs its own capacity or eviction policy.

Each `NewMemory()` store starts its own history at revision zero. Its cached grants are private to that instance, even if the cache survives a restart. A new store ignores entries from older instances and earlier library versions. Those entries expire normally. A direct `Directory.PutGrants` call with the plain scope key cannot seed these private entries.

For shared authorization across processes, connect each process to the same SQL database and table prefix, then use the same cache namespace. Redis alone cannot synchronize independent in-memory histories.

Both cached lookup methods read the latest revision from the authoritative store and look up the member at that revision in an `authzcache.Directory`. Only an exact `authzcache.ErrMiss` loads that revision and caches its grants. Wrapped and joined errors stop the lookup.

Concurrent misses on one store and directory share a fill per scope, subject and revision. A waiting caller can cancel independently. If cancellation occurs while a driver publishes a cache entry, the entry can remain valid for other requests. The canceled caller receives no grants. If the loader's own context cancels the fill, other callers can retry with their own contexts. For other failures, waiters receive the error. If the loader panics, its caller sees the panic and waiters receive an error. Both cached and uncached lookups discard results when they observe cancellation. Other processes can fill the same immutable revision independently.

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
