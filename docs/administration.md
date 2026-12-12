# Managing roles by organization

Use [authzadmin](../authzadmin) for small scopes whose roles or assignments change at runtime. A scope groups one role graph and its members under a case-sensitive key. For fixed roles, build an `authz.Access` once at startup and keep membership in your application.

## Authorize an edit

1. Resolve the actor and organization from trusted application data. Call `store.Read(ctx, scope)`. A new scope starts empty at revision zero. Reserve the first edit for trusted provisioning code.
2. Check the editor's authority against this view. Check the target member, allowed permission keys and the grants an editor may delegate, including through inheritance. Restrict edits to privileged roles and self-assignment. The actor passed to `Apply` records attribution only.
3. Pass the checked view's `Revision()` to `Apply` with the ordered changes. If you display an edit form, reject a stale form revision before applying it. On `authz.ErrConflict`, reload and repeat authorization. On a connection error, check whether the edit committed before retrying.

[Run the memory example](../examples/management/main.go) with `go -C examples/management run .`.

| Change | Effect |
| --- | --- |
| `Create`, `Delete` | Create a unique role or delete an unreferenced one. Remove assignments and detach child roles first. |
| `Grant`, `Revoke` | Edit direct permissions. Another assigned role or parent can still supply a revoked permission. |
| `Inherit`, `Detach` | Edit the child's parents. Create referenced roles first. A cycle in the final graph rejects the whole batch. |
| `Assign`, `Remove` | Edit a member's direct roles in this scope. Removing the last assignment leaves the member with no grants. |

Every accepted batch creates a revision, even if effective permissions stay the same. Use `View.Direct` to populate an editor. `Catalog` flattens the graph and loses the distinction between direct and inherited grants. `Roles` returns direct assignments. Use `Allows`, `Grants` and `Explain` on the same view for consistent results within an operation.

## Storage and history

`NewMemory()` retains all revisions for the lifetime of the store. For durable history, open a Go `database/sql` pool with your driver, then call `NewSQL(db, dialect)`. Choose `SQLite`, `MySQL` (InnoDB) or `Postgres`. The application owns the pool. The [SQLite program](../examples/integrations/persistence/main.go) uses a temporary in-memory database. Use a file for persistence across restarts.

Run `store.Migrate(ctx)` with a deployment account before serving traffic. It creates [authz_revisions](../authzadmin/sql.go) if absent. It does not upgrade an existing table. The runtime account needs SELECT and INSERT. Each insert contains the full graph, assignments, actor and UTC writer timestamp. The primary key pairs scope with revision, so only one competing insert can win. Order edits by revision, since writer clocks can differ.

Use `At(ctx, scope, revision)` to inspect history and compare adjacent views. Restrict access to this data. Anyone with database write access can change the history. Authorize live actions using current data.

Each encoded revision is limited to 4 MiB. History grows with every edit and has no automatic cleanup. A read decodes and compiles the whole scope. Bound the number of roles, permissions and members your editors can create. For large directories, frequent edits or transactions that must also change application tables, use an [application-owned schema](../examples/integrations/administration/service.go).

## Shared reads

`CachedGrants` reads the latest revision from the authoritative store and looks up the member at that revision in an `authzcache.Directory`. A miss loads that exact revision and caches its grants. Use a trusted cache and a separate namespace for each deployment and database. Rotate the namespace after restoring a backup. Never reuse a revision for different state in the same namespace.

Use the primary database for revision reads. Replica lag can delay revocations. An operation that already read the old revision can finish with those grants. Recheck at the write boundary when the action requires stronger ordering. Stop on a database or cache error. For a deliberate cache bypass, read a fresh view from the authoritative store.

## Database tests

Run `go -C examples/integrations test -race -count=1 -v -run '^TestStores$' ./administration` with Go 1.27, cgo and a C compiler. The [store tests](../examples/integrations/administration/stores_test.go) always exercise memory and SQLite. Supply disposable databases for the other cases. The tests create a table and leave test revisions in it.

| Environment variable | Value |
| --- | --- |
| `AUTHZ_MYSQL_DSN` | A go-sql-driver/mysql DSN for a MySQL 8 database |
| `AUTHZ_POSTGRES_DSN` | A pgx connection string for PostgreSQL |
| `AUTHZ_EXAMPLE_REDIS` | A Redis host and port for shared cache tests |
