# Choosing where to evaluate access

Start with a local catalog when role definitions ship with the application. Resolve membership from a verified source once per operation. A role name alone says nothing about which organization issued it.

## Decisions

| Policy result | Require | Can | HTTP status |
| --- | --- | --- | --- |
| Permit | nil | true, nil | Handler runs |
| Missing identity | ErrUnauthenticated | false, nil | 401 |
| Refusal | ErrDenied | false, nil | 403 |
| Concealed target | ErrHidden | false, nil | 404 |
| Other error | Original error | false, error | 500 |

The resolver reads a verified actor. Missing identity skips the policy. A canceled context at entry skips both callbacks. Pass the context to any later I/O. An uninitialized rule fails, and binding a nil callback panics at construction. Refused recognizes the three sentinel errors through ordinary single-error wrapping. A joined error remains an operational failure, including when it contains a denial. Never continue after a non-nil Require result.

Authenticate before applying HTTP middleware. Check the loaded record in the service. Use the same missing-record response for concealed and absent resources. Apply visibility filters before counts, pagination and exports. A worker executing on behalf of a user must resolve their current membership and load the current record. For concurrent edits, check the owner or version again in the write condition.

## Role definitions

Keys are case-sensitive UTF-8 strings of 1 to 256 bytes without control characters or surrounding whitespace. Permission definitions must be unique. Reject duplicate role IDs before converting imported definitions to a Go map. The compiler rejects undeclared grants. Repeated grants have no additional effect.

A catalog supports up to 16,384 permissions and 16,384 roles. Each role uses one bit per permission rounded up to a whole 64-bit word. A very sparse catalog still pays for each word. Keep stable IDs separate from labels in your editor. Do not recycle a deleted role ID while assignments can still refer to it.

Each role contributes its grants. Unknown permissions always fail. Unknown roles add nothing. There is no implicit administrator, inheritance or pattern matching. The [Casbin example](../examples/integrations/casbin/main.go) shows how to call an existing enforcer when you need different semantics.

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

Write an empty role list to record a member without grants. Forget removes the entry. A missing or expired entry produces ErrMiss. Reload only from a trusted current source or stop. The directory never falls back to a previously allowed decision. Entries require positive TTLs and support up to 4 MiB encoded and 16,384 assigned roles. The store can impose lower limits. Treat serialized entries as disposable when upgrading.

**Consistency matters for revocation.** Overwriting a single key uses the store's consistency guarantees. Separate catalog and membership reads can observe different updates. A stale writer can repopulate revoked data. TTL alone cannot guarantee immediate revocation. Coordinate writers using the authoritative system. If an operation requires a consistent pair, read both from one transactional source or publish immutable entries under a shared revision and verify that revision before committing the protected write. Do not use the revision of a reconstructed catalog to coordinate replicas.

## Benchmarks

Run from the repository root.

```sh
go test -run '^$' -bench BenchmarkLookup -benchmem -count=5 .
go test -run '^$' -bench BenchmarkParallel -benchmem .
go test -run '^$' -fuzz FuzzGrants -fuzztime=30s .
```

The serial benchmark compares bitsets with permission sets using the same queries and checks each result. It varies catalog size, grant density and role count. The parallel workload runs readers during publication. Neither measures identity resolution, Redis, HTTP or record loading. Record the CPU, Go version and commit with each run.

The optional examples module pins GoForj auth, cache, Redis and Casbin. Its relative replacement exercises this checkout. Run `make integrations` with `AUTHZ_EXAMPLE_REDIS=127.0.0.1:6379` against a disposable local Redis server to check independent clients. The example writes expiring data under a unique namespace.
