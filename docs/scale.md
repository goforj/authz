# Authorization lookup costs

Start with [per-user loading](administration.md#cache-active-members) for a large directory. With 64 active users in a scope of one million, `PerUser` read 64 assignments. Both bulk modes read one million. In exchange, the bulk modes could serve any member of that scope from memory.

The default checks the primary revision on each lookup. In the single-tenant run with one million users and skewed traffic, that configuration served 43,595 reads per second. The same workload reached 279,687 reads per second with `SingleWriter: true`. Use that setting only if the same handle coordinates every write. An independent writer can otherwise revoke a role without the reader seeing the change.

## Reproduce the PostgreSQL run

Set `AUTHZ_POSTGRES_DSN` for a disposable PostgreSQL database whose user can create schemas. Run the following from the repository root.

```sh
AUTHZ_SCALE=long go -C examples/integrations test -timeout 15m -v -count=1 -run '^TestScale$' ./administration
go -C examples/integrations test -run '^$' -bench '^BenchmarkGrants$' -benchmem -count=3 ./administration
go test -run '^$' -bench BenchmarkLookup -benchmem .
```

The [workload](../examples/integrations/administration/scale_test.go) creates a private schema with one role assignment per subject and drops it on exit. The long run uses 65,536 requests and 128 workers per case. The two sweeps each visit one million distinct users. For a shorter run, use `AUTHZ_SCALE=1` for 4,096 requests and 32 workers per case without the sweeps. Both runs cap the pool at 32 connections.

These measurements used Go 1.27 on an Apple M4 Max, macOS arm64, PostgreSQL 16 in Docker and GoForj Cache memory storage. The user counts describe the stored population. Latency covers the grants lookup. Throughput includes the permission checks. Neither includes HTTP or sign-in.

## Loading 64 active members

Each run loads one scope, then repeats the same 64 lookups ten times. All 640 warm lookups used zero SQL statements with `SingleWriter: true`. The first `PerUser` pass issued five statements for the role graph and one point query per member. The bulk modes used one additional statement for the entire membership.

| Members in scope | Load | Startup | First 64 | SQL at startup | SQL on first pass | Assignment rows | Retained bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | PerUser | 41.83 µs | 27.90 ms | 0 | 69 | 64 | 49,912 |
| 1,000 | PerScope | 3.08 µs | 3.35 ms | 0 | 6 | 1,000 | 131,544 |
| 1,000 | OnStartup | 2.29 ms | 10.29 µs | 6 | 0 | 1,000 | 136,600 |
| 100,000 | PerUser | 6.50 µs | 10.36 ms | 0 | 69 | 64 | 26,024 |
| 100,000 | PerScope | 1.13 µs | 44.99 ms | 0 | 6 | 100,000 | 9,485,896 |
| 100,000 | OnStartup | 47.25 ms | 12.75 µs | 6 | 0 | 100,000 | 9,484,776 |
| 1,000,000 | PerUser | 13.46 µs | 16.94 ms | 0 | 69 | 64 | 26,024 |
| 1,000,000 | PerScope | 2.88 µs | 734.54 ms | 0 | 6 | 1,000,000 | 132,588,952 |
| 1,000,000 | OnStartup | 532.86 ms | 33.96 µs | 6 | 0 | 1,000,000 | 132,489,480 |

Each of the two sweeps evicted 934,464 keys and retained 65,536. The test checked the underlying cache after every eviction. This limit applies across scopes on one handle. A longer TTL or a higher limit can increase memory use. Bulk modes retain whole scopes and have no per-user limit.

## Throughput and revocation

Four in five requests sample 64 hot users. The rest sample the full population. Every reader checks an allowed read and a denied write. The test verifies the final membership and audit counts.

- `sql` and `orm` use persistent stores directly. The `-cache` variants use `WithCache` with revision-checked grants.
- `orm-local` uses `NewCached` with `PerUser` and `SingleWriter: true`. The `-checked` and `-peer-mixed` variants use the default primary revision check.
- `-hot` uses only 64 prewarmed users. `-cold` and `-sweep` start empty and visit each selected user once.
- `-mixed` runs one writer alongside the readers. It assigns and removes a temporary membership 128 times in the long run and eight times in the short run. In `-peer-mixed` the writer uses a separate, uncached handle. Every check immediately after a committed removal must deny access.

Hits count reader lookups that avoided membership SQL, including concurrent callers that shared a fill. SQL and fills include writer traffic. The last column measures the slowest first check after removal. The heap columns here and above show the change in process heap after garbage collection. Collection of earlier objects can cause negative deltas.

### 1,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 10,115 | 11.48 ms | 19.72 ms | 25.84 ms | 228 | 15795 | 2.78 | 6.000 |  | 0 |  |
| orm | 26,925 | 3.83 ms | 9.09 ms | 12.36 ms | 90 | 5890 | 0.05 | 2.000 |  | 0 |  |
| sql-cache | 50,978 | 1.67 ms | 6.37 ms | 12.28 ms | 43 | 2468 | 0.34 | 1.082 | 98.37% | 1,069 |  |
| orm-cache | 46,641 | 1.80 ms | 6.40 ms | 11.15 ms | 49 | 3026 | 0.05 | 1.017 | 98.35% | 1,082 |  |
| orm-local | 1,853,900 | 1.50 µs | 19.21 µs | 2.33 ms | 6 | 235 | 0.26 | 0.015 | 98.47% | 1,000 |  |
| orm-local-checked | 56,235 | 1.64 ms | 5.53 ms | 8.33 ms | 43 | 2528 | 0.25 | 1.015 | 98.47% | 1,000 |  |
| orm-mixed | 30,962 | 1.98 ms | 6.75 ms | 9.63 ms | 67 | 4269 | 3.41 | 1.307 | 77.86% | 14,767 | 9.52 ms |
| orm-local-mixed | 85,623 | 1.50 µs | 14.33 µs | 2.41 ms | 8 | 385 | -3.07 | 0.080 | 98.30% | 1,256 | 37.38 µs |
| orm-local-peer-mixed | 20,659 | 2.42 ms | 9.92 ms | 17.48 ms | 62 | 3687 | 4.67 | 1.299 | 78.71% | 14,199 | 12.90 ms |

### 100,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 8,252 | 13.65 ms | 25.44 ms | 37.42 ms | 228 | 15740 | 0.01 | 6.000 |  | 0 |  |
| orm | 26,277 | 3.86 ms | 9.34 ms | 14.03 ms | 90 | 5890 | 0.02 | 2.000 |  | 0 |  |
| sql-cache | 26,611 | 1.96 ms | 14.84 ms | 21.03 ms | 81 | 5160 | 3.16 | 1.950 | 80.99% | 12,456 |  |
| orm-cache | 47,113 | 1.75 ms | 6.24 ms | 9.87 ms | 61 | 3876 | 0.07 | 1.190 | 80.99% | 12,458 |  |
| orm-local | 287,446 | 1.08 µs | 2.80 ms | 5.45 ms | 18 | 1025 | 1.13 | 0.189 | 81.08% | 12,400 |  |
| orm-local-checked | 48,850 | 1.85 ms | 6.26 ms | 9.08 ms | 55 | 3324 | 1.98 | 1.189 | 81.08% | 12,400 |  |
| orm-mixed | 28,331 | 2.07 ms | 6.96 ms | 9.93 ms | 69 | 4447 | 2.27 | 1.341 | 74.54% | 16,941 | 6.29 ms |
| orm-local-mixed | 82,694 | 1.04 µs | 3.14 ms | 6.69 ms | 22 | 1248 | -0.37 | 0.273 | 79.01% | 12,656 | 7.62 µs |
| orm-local-peer-mixed | 27,870 | 2.41 ms | 8.15 ms | 12.69 ms | 65 | 3882 | 3.80 | 1.340 | 74.56% | 16,922 | 7.51 ms |

### 1,000,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 8,388 | 13.51 ms | 26.04 ms | 38.06 ms | 228 | 15739 | -0.01 | 6.000 |  | 0 |  |
| orm | 25,452 | 4.05 ms | 9.73 ms | 13.29 ms | 90 | 5888 | 0.02 | 2.000 |  | 0 |  |
| sql-cache | 27,652 | 2.12 ms | 15.74 ms | 21.62 ms | 83 | 5315 | 3.27 | 2.000 | 80.00% | 13,104 |  |
| orm-cache | 41,383 | 2.00 ms | 6.98 ms | 10.98 ms | 62 | 3923 | 0.09 | 1.200 | 80.00% | 13,105 |  |
| orm-local | 279,687 | 1.04 µs | 2.77 ms | 5.38 ms | 19 | 1069 | 1.17 | 0.200 | 80.03% | 13,090 |  |
| orm-local-checked | 43,595 | 2.02 ms | 7.35 ms | 11.43 ms | 56 | 3368 | 2.01 | 1.200 | 80.03% | 13,090 |  |
| orm-hot | 61,292 | 1.54 ms | 5.09 ms | 7.82 ms | 48 | 2945 | -2.27 | 1.000 | 100.00% | 0 |  |
| orm-cold | 27,246 | 3.75 ms | 8.92 ms | 12.22 ms | 121 | 7939 | 11.53 | 2.000 | 0.00% | 65,536 |  |
| orm-local-hot | 4,500,532 | 2.12 µs | 4.33 µs | 5.38 µs | 5 | 161 | -11.47 | 0.000 | 100.00% | 0 |  |
| orm-local-cold | 61,198 | 1.56 ms | 5.11 ms | 7.64 ms | 75 | 4783 | 23.78 | 1.000 | 0.00% | 65,536 |  |
| orm-mixed | 33,424 | 2.04 ms | 6.88 ms | 10.05 ms | 69 | 4426 | -9.51 | 1.337 | 74.88% | 16,717 | 17.81 ms |
| orm-local-mixed | 80,000 | 1.00 µs | 3.32 ms | 7.21 ms | 22 | 1285 | -0.10 | 0.281 | 78.14% | 13,346 | 2.50 µs |
| orm-local-peer-mixed | 33,872 | 1.94 ms | 6.51 ms | 9.41 ms | 66 | 3932 | 3.88 | 1.352 | 73.45% | 17,652 | 5.70 ms |
| orm-local-sweep | 47,293 | 1.91 ms | 6.76 ms | 11.29 ms | 78 | 4550 | 25.46 | 1.000 | 0.00% | 1,000,000 |  |

### 1,000,000 users in 1,000 tenants

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,416 | 12.56 ms | 21.57 ms | 26.87 ms | 228 | 15743 | 0.01 | 6.000 |  | 0 |  |
| orm | 21,048 | 4.36 ms | 13.83 ms | 18.30 ms | 144 | 9335 | 0.31 | 2.816 |  | 0 |  |
| sql-cache | 21,940 | 2.41 ms | 18.46 ms | 28.85 ms | 83 | 5318 | 3.25 | 2.000 | 80.00% | 13,110 |  |
| orm-cache | 27,068 | 2.19 ms | 15.11 ms | 21.63 ms | 99 | 6291 | 0.09 | 1.764 | 80.00% | 13,108 |  |
| orm-local | 137,361 | 1.29 µs | 4.69 ms | 15.42 ms | 23 | 1361 | 3.55 | 0.276 | 80.03% | 13,090 |  |
| orm-local-checked | 33,764 | 2.38 ms | 9.07 ms | 17.73 ms | 60 | 3621 | 4.40 | 1.261 | 80.03% | 13,090 |  |
| orm-hot | 52,786 | 1.69 ms | 5.95 ms | 9.00 ms | 48 | 2939 | -2.26 | 1.000 | 100.00% | 0 |  |
| orm-cold | 15,616 | 6.96 ms | 14.67 ms | 21.04 ms | 204 | 13231 | 11.49 | 3.239 | 0.00% | 65,536 |  |
| orm-local-hot | 4,901,904 | 2.46 µs | 4.00 µs | 4.79 µs | 5 | 161 | -11.43 | 0.000 | 100.00% | 0 |  |
| orm-local-cold | 44,575 | 1.92 ms | 7.29 ms | 12.85 ms | 81 | 5040 | 26.17 | 1.076 | 0.00% | 65,536 |  |
| orm-mixed | 21,552 | 2.34 ms | 16.62 ms | 25.25 ms | 103 | 6553 | -10.76 | 1.857 | 79.90% | 13,427 | 22.20 ms |
| orm-local-mixed | 65,528 | 1.21 µs | 4.14 ms | 11.03 ms | 26 | 1498 | 3.44 | 0.339 | 80.03% | 13,346 | 2.33 µs |
| orm-local-peer-mixed | 26,695 | 2.27 ms | 8.57 ms | 14.29 ms | 64 | 3853 | 4.48 | 1.347 | 79.96% | 13,388 | 26.33 ms |
| orm-local-sweep | 50,496 | 1.83 ms | 6.28 ms | 9.94 ms | 77 | 4521 | 27.82 | 1.005 | 0.00% | 1,000,000 |  |

## Budgets and limits

At one million subjects in a single tenant the initial ORM path used six statements and 357 allocations per lookup. Profiling identified repeated graph loads and full-row reads. Reusing the compiled graph and projecting the revision and assigned roles reduced the original short run to 2.001 statements and 85 allocations per read.

The test allows two statements per uncached single-tenant ORM lookup plus five startup statements. It requires at least 70% effective hits for the skewed cache workload, at least 99% for prewarmed keys and zero for unique cold keys. Cached single-tenant reads must average at most 2.3 statements. Reads across many tenants have a six-statement ceiling on average. The single-writer path allows at most one statement per membership miss plus five per tenant and requires zero SQL for prewarmed users. A point query must return only the selected user's row in this dataset.

A separate SQLite benchmark over 1,000 members measured the following medians across three runs. Each iteration loads the same user's grants and checks one permission.

| Path | Time per lookup | Allocations |
| --- | ---: | ---: |
| SQL | 37.65 µs | 160 |
| SQL with a warm memory directory | 5.00 µs | 25 |
| ORM | 14.41 µs | 73 |
| ORM with a warm memory directory | 5.77 µs | 40 |
| PerUser with the default revision check | 5.62 µs | 34 |
| PerUser with SingleWriter | 493.4 ns | 5 |
| PerScope with SingleWriter | 78.08 ns | 0 |
| OnStartup with SingleWriter | 77.96 ns | 0 |
| In-memory editor | 62.26 ns | 0 |
| Pinned view | 16.72 ns | 0 |

A static single-role check over eight keys took 12.85 ns with zero allocations. A pinned view represents one revision. The in-memory editor keeps serialized history and grows with edits. Use persistent storage for large directories.

A committed ORM pool retains up to 256 compiled scope graphs. Each `NewCached` handle retains up to 4,096 scope graphs. Their sizes depend on role definitions. A concurrent edit can commit after a revision check. Recheck at the write boundary and coordinate the edit transaction when stronger serialization is required. Full history views and batch administration can load a whole scope. Keep request paths on targeted lookups and scoped membership edits.
