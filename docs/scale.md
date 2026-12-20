# Authorization lookup costs

Choose a compiled static policy for fixed roles. The in-memory editor keeps a validated current view and a serialized history, so its storage grows with every edit. Keep it for small scopes and tests. Use persistent storage for large directories.

## Reproduce the PostgreSQL run

Set `AUTHZ_POSTGRES_DSN` for a disposable PostgreSQL database whose user can create schemas. Run the following from the repository root.

```sh
AUTHZ_SCALE=1 go -C examples/integrations test -timeout 5m -v -count=1 -run '^TestScale$' ./administration
go -C examples/integrations test -run '^$' -bench '^BenchmarkGrants$' -benchmem ./administration
go test -run '^$' -bench BenchmarkLookup -benchmem .
```

For a longer run, use `AUTHZ_SCALE=long`. The test creates a private schema with one role assignment per subject and drops the schema on exit. The short run uses 4,096 requests and 32 workers per case. The long run uses 65,536 requests and 128 workers. Both cap the pool at 32 connections.

Four in five requests sample 64 hot subjects. The rest sample the full population. The `orm-hot` case prewarms those 64 subjects. The `orm-cold` case requests each subject once with an empty cache. Each worker checks an allowed read and a denied write. The mixed cases also grant and remove a temporary membership eight times in the short run and 128 times in the long run. Every removal must take effect on the first subsequent check. The test checks the final number of active members and audit records.

## Long run

These measurements used Go 1.27 on an Apple M4 Max, macOS arm64, PostgreSQL 16 in Docker and GoForj Cache memory storage. One million is the number of stored subjects. The busiest case has 128 workers. Latencies are in milliseconds. The last column shows the longest check immediately after a committed removal.

Effective hit rate measures the share of reader requests that avoided a membership query, including callers that shared an in-flight fill. A cache slot containing a different key counts as a miss when it requires a database lookup. Fills and total query counts include writer traffic in the mixed cases. Retained heap is the change in process heap after garbage collection in MiB. Collection of objects from earlier cases can produce negative deltas.

| Subjects | Tenants | Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | Queries/read | Effective hits | Fills | After revoke |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1 | sql | 9,569 | 11.74 | 21.16 | 29.88 | 229 | 15768 | 2.83 | 6.000 |  | 0 |  |
| 1,000 | 1 | orm | 29,033 | 3.47 | 8.39 | 11.67 | 91 | 5861 | 0.03 | 2.000 |  | 0 |  |
| 1,000 | 1 | sql-cache | 46,558 | 1.54 | 6.20 | 12.11 | 45 | 2533 | 0.37 | 1.081 | 98.37% | 1065 |  |
| 1,000 | 1 | orm-cache | 59,361 | 1.50 | 5.19 | 7.66 | 51 | 3091 | 0.08 | 1.017 | 98.35% | 1083 |  |
| 1,000 | 1 | orm-mixed | 32,626 | 1.76 | 6.53 | 9.75 | 71 | 4391 | 3.50 | 1.317 | 76.92% | 15384 | 9.57 |
| 100,000 | 1 | sql | 9,873 | 11.46 | 20.34 | 28.02 | 229 | 15716 | -3.60 | 6.000 |  | 0 |  |
| 100,000 | 1 | orm | 32,744 | 3.21 | 7.75 | 10.58 | 91 | 5865 | 0.00 | 2.000 |  | 0 |  |
| 100,000 | 1 | sql-cache | 31,794 | 1.65 | 12.80 | 18.20 | 84 | 5241 | 3.11 | 1.950 | 81.00% | 12449 |  |
| 100,000 | 1 | orm-cache | 56,264 | 1.65 | 5.51 | 8.20 | 64 | 3961 | 0.09 | 1.190 | 81.00% | 12454 |  |
| 100,000 | 1 | orm-mixed | 36,431 | 1.81 | 6.03 | 8.69 | 73 | 4583 | 1.64 | 1.352 | 73.41% | 17681 | 5.25 |
| 1,000,000 | 1 | sql | 9,821 | 11.76 | 20.64 | 27.19 | 229 | 15715 | -4.69 | 6.000 |  | 0 |  |
| 1,000,000 | 1 | orm | 31,652 | 3.33 | 8.05 | 11.12 | 91 | 5863 | -0.01 | 2.000 |  | 0 |  |
| 1,000,000 | 1 | sql-cache | 28,693 | 1.92 | 14.33 | 20.26 | 86 | 5398 | 3.25 | 2.000 | 80.00% | 13105 |  |
| 1,000,000 | 1 | orm-cache | 47,596 | 1.89 | 6.72 | 11.06 | 65 | 4005 | 0.12 | 1.200 | 80.00% | 13105 |  |
| 1,000,000 | 1 | orm-hot | 48,084 | 1.63 | 6.92 | 16.07 | 50 | 3007 | -3.12 | 1.000 | 100.00% | 0 |  |
| 1,000,000 | 1 | orm-cold | 24,718 | 3.82 | 10.04 | 17.34 | 128 | 8074 | 11.56 | 2.000 | 0.00% | 65536 |  |
| 1,000,000 | 1 | orm-mixed | 33,091 | 1.97 | 6.78 | 9.91 | 73 | 4565 | -6.93 | 1.349 | 73.74% | 17467 | 11.04 |
| 1,000,000 | 1,000 | sql | 9,496 | 11.90 | 22.63 | 33.88 | 229 | 15716 | -4.61 | 6.000 |  | 0 |  |
| 1,000,000 | 1,000 | orm | 18,651 | 4.09 | 14.91 | 25.88 | 145 | 9282 | 0.30 | 2.814 |  | 0 |  |
| 1,000,000 | 1,000 | sql-cache | 22,561 | 2.37 | 18.43 | 31.94 | 86 | 5398 | 3.30 | 2.000 | 80.00% | 13110 |  |
| 1,000,000 | 1,000 | orm-cache | 29,002 | 1.95 | 13.93 | 21.84 | 103 | 6402 | 0.09 | 1.772 | 80.00% | 13108 |  |
| 1,000,000 | 1,000 | orm-hot | 60,698 | 1.49 | 5.09 | 7.89 | 50 | 3005 | -3.11 | 1.000 | 100.00% | 0 |  |
| 1,000,000 | 1,000 | orm-cold | 16,528 | 6.39 | 13.11 | 19.08 | 211 | 13312 | 11.51 | 3.227 | 0.00% | 65536 |  |
| 1,000,000 | 1,000 | orm-mixed | 22,444 | 1.97 | 13.73 | 19.64 | 106 | 6615 | -8.27 | 1.853 | 79.90% | 13429 | 19.31 |

## Budgets and limits

At one million subjects in a single tenant the initial ORM path used six statements and 357 allocations per lookup. Profiling pointed to repeated graph loads and materializing full rows. Reusing the compiled graph and projecting the revision and assigned roles reduced the short run to 2.001 statements and 85 allocations per read. The cached path avoided membership queries for 3,211 of 4,096 reads (78.39%).

The test allows two statements per uncached single-tenant ORM lookup plus five startup statements. It requires at least 70% effective hits for the skewed cache workload, at least 99% for prewarmed keys and zero for unique cold keys. Cached single-tenant reads must average at most 2.3 statements. Reads across many tenants have a six-statement ceiling on average. Compare latency on the same hardware before setting service budgets.

A separate 1,000-member SQLite benchmark measured 17.9 microseconds per ORM lookup, 13.0 with a memory cache, 51.9 for SQL and 5.9 for SQL with a warm directory. The current in-memory view took 226 nanoseconds per lookup and 1.79 microseconds with external caching. A static single-role check over eight keys took 14.7 nanoseconds. Those microbenchmarks exclude HTTP and session handling.

A committed ORM pool retains up to 256 compiled scope graphs. Graph size depends on role definitions. Shared grants use [bounded slots](administration.md) and a positive TTL. A lookup always reads the primary revision first. A concurrent edit can commit after that read. Recheck at the write boundary and coordinate the edit transaction when stronger serialization is required. Full history views and batch administration can load a whole scope. Use targeted lookups and scoped membership edits on request paths.
