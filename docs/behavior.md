# Choosing where to evaluate access

Start with a local catalog when role definitions ship with the application. Resolve membership from a verified source once per operation. A role name alone says nothing about which organization issued it.

## Explaining a grant

`Snapshot.Explain` uses the same permission index as `Allows`. A breadth-first search finds one shortest grant path. Ties follow assignment order, then parent declaration order. A flat catalog has only direct grants. Denials have an empty path. Branch on `Allowed` and reserve `Reason` for diagnostics. Keep role names and paths out of public denial responses.

For [managed roles](administration.md), use `View.Explain` to include the scope's stored revision. A permission disappears from the index when the last role granting it loses that grant.

## Decisions

| Policy result | Require | Can | HTTP status |
| --- | --- | --- | --- |
| Permit | nil | true, nil | Handler runs |
| Missing identity | ErrUnauthenticated | false, nil | 401 |
| Refusal | ErrDenied | false, nil | 403 |
| Concealed target | ErrHidden | false, nil | 404 |
| Other error | Original error | false, error | 500 |

The resolver reads a verified actor. Missing identity skips the policy. A canceled context at entry skips both callbacks. If the resolver returns after cancellation, both single and batch checks return the context error even when the resolver found no actor. Rules and policy combinators check for cancellation before and after each policy callback. Cancellation during a check discards approvals and batch results. An operational error returned by the callback takes precedence. Pass the context to any later I/O. An uninitialized rule fails, and binding a nil callback panics at construction. Refused recognizes the three sentinel errors through ordinary single-error wrapping. A joined error remains an operational failure, including when it contains a denial. Never continue after a non-nil Require result.

Authenticate before applying HTTP middleware. Check the loaded record in the service. Use the same missing-record response for concealed and absent resources. Apply visibility filters before counts, pagination and exports. A worker executing on behalf of a user must resolve their current membership and load the current record. For concurrent edits, check the owner or version again in the write condition.

## Policy composition

Compose typed functions before calling `Bind`. Each function receives the same verified actor and target and returns an error or nil. Checks run in the order you supply them.

| Function | Success | Ordinary denial | Hidden, unauthenticated or operational error |
| --- | --- | --- | --- |
| All | Continue until all checks pass | Stop and return the denial | Stop and return the error |
| Any | Stop and permit | Try the next policy, returning the first denial if none permit | Stop and return the error |
| Not | Return ErrDenied | Permit | Return the error unchanged |

An ordinary denial is `ErrDenied`, `Deny(reason)` or a single-error wrapper around either. Joined errors always stop evaluation. Use `Not` only for a predicate whose negative answer should grant access. Keep required tenant checks outside alternatives. A successful alternative skips every later check. Passing no checks to `Any` or `All`, or passing a nil policy, panics during construction.

`Rule.CanMany` resolves the actor once for a nonempty slice. It runs the policy on each target sequentially. A missing actor produces all false results. A policy failure returns a nil slice and the error. An empty slice skips resolution. The batch does not open a transaction or freeze external data. Resolve a single grant set for the actor if you need consistent permissions throughout the batch.

## Strict checks

Use typed constants for application-defined names. Use `authz.Role(input)` or `authz.Permission(input)` for values from an editor or configuration file. A conversion preserves the exact string and performs no validation. The application must still verify who can assign a role or delegate a permission.

`Resource.Permission` constructs a dotted permission from a resource and an action. Both components must be valid keys without dots. Invalid components or a combined key longer than 256 bytes return the empty permission. A catalog rejects that value. Existing keys such as `device:read` remain valid and distinct from `device.read`. No conversion or migration happens automatically.

| Call | Known keys | Unknown key |
| --- | --- | --- |
| Snapshot.ValidatePermissions | Returns nil even for unassigned permissions | ErrUnknownPermission |
| Snapshot.ValidateRoles | Returns nil even for roles with no grants | ErrUnknownRole |
| Access.Check or Snapshot.Check | Returns the decision and nil | Returns false and an error |
| Allows | Returns the decision | Unknown permissions fail and unknown roles contribute nothing |

Validation stops at the first unknown key. `Check` validates the permission first, then every role, even if another role grants access. With no roles, a known permission returns false and nil. Use `errors.Is` to classify the wrapped errors. They are configuration or input errors, so policies propagate them through `Can` and `Require`. Keep the details internal. The HTTP adapter sends an opaque server error.

For an independent list of valid permissions, use `New(Catalog)`. A misspelling in a direct grant passed to `NewRoles` or `MustNew` defines a new key. Validating that same spelling against the inferred catalog cannot detect it. Check required references again when replacing a catalog.

## Role definitions

Keys are case-sensitive UTF-8 strings of 1 to 256 bytes without control characters or surrounding whitespace. Permission definitions must be unique. Reject duplicate role IDs before converting imported definitions to a Go map. The compiler rejects undeclared grants. Repeated grants have no additional effect.

A catalog supports up to 16,384 permissions and 16,384 roles. Each role uses one bit per permission rounded up to a whole 64-bit word. A very sparse catalog still pays for each word. Keep stable IDs separate from labels in your editor. Do not recycle a deleted role ID while assignments can still refer to it.

Each role contributes its grants. Unknown permissions always fail. Unknown roles add nothing. There is no implicit administrator or pattern matching. The [Casbin example](../examples/integrations/casbin/main.go) shows how to call an existing enforcer when you need different semantics.

### Inheritance and edits

`NewRoles` infers the available permissions from direct grants. A child can inherit several parents in any declaration order. An inherited permission is granted once, even through multiple paths. Duplicate role declarations, missing parents and cycles are errors. Use an explicit `Catalog` with `New` when you need a separate list of allowed keys. Both `CanAny` and `CanAll` reject an empty request. Unknown keys never satisfy a check.

Inheritance is resolved at construction. `Snapshot.Catalog` returns **flattened grants**. Editing a parent in that copy will leave the child's existing grants intact. Retain your role definitions. Publish a complete replacement with `ReplaceRoles` using the editor's expected revision. This recomputes inherited permissions before the new snapshot becomes visible. Apply the same rule when storing a flattened catalog in a shared cache. Refresh previously resolved grants after edits.

## Local edits

The constructor copies grants into private indexes. Callers can reuse or edit the original slices and maps after construction. Avoid changing inputs during a call. Readers can share an Access across goroutines. Writers serialize validation and publish a complete revision. A failed replacement leaves the old revision readable. A snapshot stays valid until the caller releases it, even if newer grants have been published.

Revision numbers belong to a single Access instance. They restart at one after reconstruction. Authorize edits separately, prevent self-promotion and check delegation rights. A successful local edit changes neither the backing database nor another process.

## Shared data

| Deployment | Membership | Catalog | Reads per operation |
| --- | --- | --- | --- |
| Single process | Already resolved | Local Access | No store calls |
| Shared membership | Directory.Roles | Local Access | One store read |
| Shared definitions | Directory.Roles | Directory.Catalog | Two store reads, one compilation |

Pass the same namespace to each process in a deployment. Choose a different one for unrelated applications. Use a trusted scope ID and subject ID from authenticated state. Scope both the data query and permission check. For a shared catalog across organizations, still verify the subject belongs to the requested organization.

The directory borrows the store. The application configures connections, transport, access control and shutdown. Only trusted writers may change grants. Hashed keys keep field boundaries distinct. The values are ordinary JSON. Anyone able to write those entries could grant permission. Protect the store accordingly.

Write an empty role list to record a member without grants. Forget removes the entry. A missing or expired entry produces ErrMiss. If a cache read completes after cancellation, the directory discards the value and returns the context error. Reload only from a trusted current source or stop. The directory never falls back to a previously allowed decision. Entries require positive TTLs and support up to 4 MiB encoded and 16,384 assigned roles. The store can impose lower limits. Treat serialized entries as disposable when upgrading.

**Consistency matters for revocation.** Overwriting a single key uses the store's consistency guarantees. Separate catalog and membership reads can observe different updates. A stale writer can repopulate revoked data. TTL alone cannot guarantee immediate revocation. Coordinate writers using the authoritative system. If an operation requires a consistent pair, read both from one transactional source or publish immutable entries under a shared revision and verify that revision before committing the protected write. Do not use the revision of a reconstructed catalog to coordinate replicas.

## Editing roles across processes

Run `go -C examples/integrations/administration run .` with Go 1.27, cgo and a C compiler. Alice starts with rename permission. Pat removes that grant. Alice's next check denies the action and Pat's second edit against the old revision fails.

The example keeps a small organization's catalog and assignments in one SQLite row. Each edit reads the actor's current authority and checks the proposed change against a separate delegation rule. Managers can delegate read and rename. They cannot edit their own membership, give someone administrative privileges, or alter a protected role. The application writes the change, advances the revision and inserts an audit entry in one transaction. An audit failure rolls back the edit.

A cache entry holds one member's effective permissions for an exact namespace, organization, subject and positive revision. A miss loads that revision from SQLite. If a newer edit has already replaced the row, the lookup returns `ErrConflict`. Repeat the operation with fresh authority. An empty grant set is a hit. A store outage stops the operation. No background refresh or notification is required.

This strategy prevents old fills from replacing a newer decision. It cannot revoke an operation that has already read the previous revision. Recheck the revision inside the write transaction for sensitive operations. Get the revision from the authoritative store. Neither a client-provided value nor a process-local snapshot revision is suitable. Rotate the cache namespace if restoring older data or reusing organization IDs. Old entries remain until expiry. Directory.Forget removes only the separate role assignment entry.

One revision per organization favors small teams. An edit makes every member in the organization cold on the next lookup. For large or frequently edited catalogs, measure that cost against an indexed database query. Use a durable monotonic revision that covers every input to the grant calculation. Keep ownership and other record-dependent checks outside the cached grant set.

The [cross-process test](../examples/integrations/administration/service_test.go) gives two processes independent Redis clients and the same SQLite database. It replays a delayed cache fill after revoking Alice's role, then starts a reader and verifies that both processes deny access. Run it with a disposable Redis server.

```sh
AUTHZ_EXAMPLE_REDIS=127.0.0.1:6379 go -C examples/integrations test -race -count=1 -run '^TestReplica$' ./administration
```

## Benchmarks

Run from the repository root.

```sh
go test -run '^$' -bench BenchmarkLookup -benchmem -count=5 .
go test -run '^$' -bench BenchmarkParallel -benchmem .
go test -run '^$' -fuzz FuzzGrants -fuzztime=30s .
```

The serial benchmark compares bitsets with permission sets using the same queries and checks each result. It varies catalog size, grant density and role count. The parallel workload runs readers during publication. Neither measures identity resolution, Redis, HTTP or record loading. Record the CPU, Go version and commit with each run.

The optional examples module pins GoForj auth, cache, Redis and Casbin. Its relative replacement exercises this checkout. Run `make integrations` with `AUTHZ_EXAMPLE_REDIS=127.0.0.1:6379` against a disposable local Redis server to check independent clients. The example writes expiring data under a unique namespace.
