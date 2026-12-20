# Authorization lookup costs

Choose a compiled static policy for fixed roles. The in-memory editor keeps a validated current view and a serialized history, so its storage grows with every edit. Keep it for small scopes and tests. Use persistent storage for large directories.

## Reproduce the PostgreSQL run

Set `AUTHZ_POSTGRES_DSN` for a disposable PostgreSQL database whose user can create schemas. Run the following from the repository root.

```sh
AUTHZ_SCALE=1 go -C examples/integrations test -timeout 5m -v -count=1 -run '^TestScale$' ./administration
go -C examples/integrations test -run '^$' -bench '^BenchmarkGrants$' -benchmem ./administration
go test -run '^$' -bench BenchmarkLookup -benchmem .
```

The scale test seeds a private schema with one role assignment per subject and drops it on exit. Each case runs 4,096 lookups with 32 workers and a pool capped at 32 connections. Four in five requests sample 64 hot subjects. The rest sample the full population. Every worker checks an allowed read and a denied write. Mixed runs also grant and remove a temporary membership eight times. Each removal must be visible on the first subsequent check.

The run below used Go 1.27 on an Apple M4 Max, macOS arm64, local PostgreSQL 16 in Docker and GoForj Cache memory storage. These are short local samples. One million denotes stored subjects. The test does not simulate one million simultaneous connections. Database calls include writer traffic in mixed runs. Heap change is a process sample affected by garbage collection. Hits include fill rechecks, and coalesced waiters may perform no fill. The last column is the longest lookup after a committed removal.

| Users, tenants and path | Ops/s | p50 | p95 | p99 | Allocs/op | Bytes/op | Heap change (B) | Queries/op | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1000-users-1-tenants/sql | 3610 | 2.421375ms | 4.486334ms | 14.025208ms | 212 | 15501 | 4240944 | 6.000 | 0 | 0 | 0s |
| 1000-users-1-tenants/orm | 11106 | 1.253167ms | 2.094583ms | 3.594458ms | 85 | 5583 | 1873912 | 2.001 | 0 | 0 | 0s |
| 1000-users-1-tenants/sql-cache | 15830 | 414.416µs | 3.069291ms | 4.097625ms | 73 | 4576 | 1516672 | 1.719 | 3474 | 589 | 0s |
| 1000-users-1-tenants/orm-cache | 52511 | 500.334µs | 1.235959ms | 1.801125ms | 62 | 3839 | 2400424 | 1.144 | 3496 | 589 | 0s |
| 1000-users-1-tenants/orm-mixed | 30791 | 571.333µs | 1.570208ms | 2.415292ms | 76 | 4749 | 335808 | 1.350 | 2935 | 1098 | 2.238417ms |
| 100000-users-1-tenants/sql | 7855 | 3.069375ms | 4.661917ms | 5.639708ms | 210 | 14802 | -86120 | 6.000 | 0 | 0 | 0s |
| 100000-users-1-tenants/orm | 12305 | 1.0275ms | 2.129875ms | 3.186458ms | 85 | 5568 | 686120 | 2.001 | 0 | 0 | 0s |
| 100000-users-1-tenants/sql-cache | 13883 | 372.666µs | 2.765625ms | 3.926167ms | 88 | 5642 | 1489640 | 2.075 | 3172 | 881 | 0s |
| 100000-users-1-tenants/orm-cache | 48828 | 506.792µs | 1.232583ms | 3.635167ms | 67 | 4187 | 742200 | 1.215 | 3205 | 881 | 0s |
| 100000-users-1-tenants/orm-mixed | 30533 | 600.5µs | 1.580209ms | 2.569375ms | 78 | 4914 | 1585680 | 1.378 | 2816 | 1212 | 3.95225ms |
| 1000000-users-1-tenants/sql | 8027 | 2.881334ms | 4.588833ms | 8.404666ms | 210 | 14813 | 521344 | 6.000 | 0 | 0 | 0s |
| 1000000-users-1-tenants/orm | 14056 | 1.00125ms | 1.627667ms | 2.818041ms | 85 | 5572 | 3109136 | 2.001 | 0 | 0 | 0s |
| 1000000-users-1-tenants/sql-cache | 12532 | 623.917µs | 4.113708ms | 6.141667ms | 88 | 5633 | 382384 | 2.080 | 3198 | 885 | 0s |
| 1000000-users-1-tenants/orm-cache | 45268 | 588.416µs | 1.379083ms | 1.804875ms | 67 | 4207 | 587992 | 1.216 | 3213 | 885 | 0s |
| 1000000-users-1-tenants/orm-mixed | 25292 | 619.334µs | 1.494208ms | 2.109667ms | 74 | 4654 | 2471888 | 1.328 | 3086 | 1006 | 1.639167ms |
| 1000000-users-1000-tenants/sql | 4671 | 4.205416ms | 15.765541ms | 34.164833ms | 210 | 14797 | 1927480 | 6.000 | 0 | 0 | 0s |
| 1000000-users-1000-tenants/orm | 8354 | 1.28325ms | 7.907875ms | 16.736042ms | 149 | 9666 | 1562064 | 3.027 | 0 | 0 | 0s |
| 1000000-users-1000-tenants/sql-cache | 15015 | 627.084µs | 3.967417ms | 4.973708ms | 88 | 5631 | 1762376 | 2.080 | 3191 | 885 | 0s |
| 1000000-users-1000-tenants/orm-cache | 27344 | 646.625µs | 4.0445ms | 5.152167ms | 103 | 6512 | 300016 | 1.798 | 3199 | 885 | 0s |
| 1000000-users-1000-tenants/orm-mixed | 12012 | 583.083µs | 3.800375ms | 5.39725ms | 109 | 6872 | 1811672 | 1.889 | 3191 | 903 | 1.521208ms |

## Budgets and limits

At one million subjects in a single tenant the initial ORM path used six statements and 357 allocations per lookup. Profiling pointed to repeated graph loads and materializing full rows. Reusing the compiled graph and projecting the revision and assigned roles reduced that to 2.001 statements and 85 allocations. The cached path recorded 3,213 cache hits per 4,096 reads, about 78%. The test allows two statements per uncached single-tenant ORM lookup plus five startup statements. It requires at least 70% hits for the skewed cache workload and at most 2.3 statements per cached single-tenant read. Cold reads across many tenants have a six-statement ceiling on average. Compare latency on the same hardware before setting service budgets.

A separate 1,000-member SQLite benchmark measured 17.9 microseconds per ORM lookup, 13.0 with a memory cache, 51.9 for SQL and 5.9 for SQL with a warm directory. The current in-memory view took 226 nanoseconds per lookup and 1.79 microseconds with external caching. A static single-role check over eight keys took 14.7 nanoseconds. Those microbenchmarks exclude HTTP and session handling.

A committed ORM pool retains up to 256 compiled scope graphs. Graph size depends on role definitions. Shared grants use [bounded slots](administration.md) and a positive TTL. A lookup always reads the primary revision first. A concurrent edit can commit after that read. Recheck at the write boundary and coordinate the edit transaction when stronger serialization is required. Full history views and batch administration can load a whole scope. Use targeted lookups and scoped membership edits on request paths.
