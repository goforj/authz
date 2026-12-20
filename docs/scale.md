# Authorization lookup costs

Start with [per-user loading](administration.md#cache-active-members) for a large directory. With 64 active users in a scope of one million, `PerUser` read 64 assignments. Both bulk modes read one million. In exchange, the bulk modes could serve any member of that scope from memory.

The default checks the primary revision on each lookup. In the single-tenant run with one million users and skewed traffic, that configuration served 51,561 reads per second. The same workload reached 289,608 reads per second with `SingleWriter: true`. Use that setting only if the same handle coordinates every write. An independent writer can otherwise revoke a role without the reader seeing the change.

## Reproduce the PostgreSQL run

Set `AUTHZ_POSTGRES_DSN` for a disposable PostgreSQL database whose user can create schemas. Run the following from the repository root.

```sh
AUTHZ_SCALE=long go -C examples/integrations test -timeout 15m -v -count=1 -run '^TestScale$' ./administration
go -C examples/integrations test -run '^$' -bench '^BenchmarkGrants$' -benchmem -benchtime=400ms -count=3 ./administration
go test -run '^$' -bench BenchmarkLookup -benchmem .
```

The [workload](../examples/integrations/administration/scale_test.go) creates a private schema with one role assignment per subject and drops it on exit. The long run uses 65,536 requests and 128 workers per case. The two sweeps each visit one million distinct users. For a shorter run, use `AUTHZ_SCALE=1` for 4,096 requests and 32 workers per case without the sweeps. Both runs cap the pool at 32 connections.

These measurements used Go 1.27 on an Apple M4 Max, macOS arm64, PostgreSQL 16 in Docker, GoForj ORM v0.4.1 and GoForj Cache v0.10.2 with its memory driver. The user counts describe the stored population. Latency covers the grants lookup. Throughput includes the permission checks. Neither includes HTTP or sign-in.

## Loading 64 active members

Each run loads one scope, then repeats the same 64 lookups ten times. All 640 warm lookups used zero SQL statements with `SingleWriter: true`. The first `PerUser` pass issued five statements for the role graph and one point query per member. The bulk modes used one additional statement for the entire membership.

| Members in scope | Load | Startup | First 64 | SQL at startup | SQL on first pass | Assignment rows | Retained bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | PerUser | 31.25 µs | 19.00 ms | 0 | 69 | 64 | 39,848 |
| 1,000 | PerScope | 1.54 µs | 3.55 ms | 0 | 6 | 1,000 | 131,752 |
| 1,000 | OnStartup | 2.74 ms | 19.62 µs | 6 | 0 | 1,000 | 127,904 |
| 100,000 | PerUser | 10.42 µs | 10.88 ms | 0 | 69 | 64 | 26,504 |
| 100,000 | PerScope | 3.67 µs | 52.92 ms | 0 | 6 | 100,000 | 9,485,728 |
| 100,000 | OnStartup | 42.28 ms | 13.46 µs | 6 | 0 | 100,000 | 9,485,056 |
| 1,000,000 | PerUser | 11.08 µs | 11.92 ms | 0 | 69 | 64 | 25,720 |
| 1,000,000 | PerScope | 2.08 µs | 710.85 ms | 0 | 6 | 1,000,000 | 132,539,816 |
| 1,000,000 | OnStartup | 605.12 ms | 30.96 µs | 6 | 0 | 1,000,000 | 132,538,896 |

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
| sql | 10,461 | 11.20 ms | 19.18 ms | 24.29 ms | 228 | 15800 | 2.83 | 6.000 |  | 0 |  |
| orm | 29,631 | 3.45 ms | 8.24 ms | 11.38 ms | 90 | 5888 | 0.01 | 2.000 |  | 0 |  |
| sql-cache | 49,746 | 1.47 ms | 5.83 ms | 12.49 ms | 43 | 2467 | 0.40 | 1.082 | 98.36% | 1,075 |  |
| orm-cache | 57,678 | 1.59 ms | 5.38 ms | 8.13 ms | 49 | 3029 | 0.08 | 1.017 | 98.35% | 1,084 |  |
| orm-local | 1,923,938 | 1.63 µs | 9.38 µs | 2.07 ms | 6 | 237 | 0.17 | 0.015 | 98.47% | 1,000 |  |
| orm-local-checked | 57,662 | 1.48 ms | 4.94 ms | 7.36 ms | 43 | 2532 | 0.25 | 1.015 | 98.47% | 1,000 |  |
| orm-mixed | 36,915 | 1.79 ms | 6.09 ms | 8.69 ms | 67 | 4250 | 3.38 | 1.303 | 78.29% | 14,483 | 7.44 ms |
| orm-local-mixed | 122,959 | 1.54 µs | 5.58 µs | 2.02 ms | 8 | 384 | -3.03 | 0.079 | 98.34% | 1,256 | 2.21 µs |
| orm-local-peer-mixed | 34,243 | 1.89 ms | 6.49 ms | 10.30 ms | 63 | 3754 | 5.33 | 1.310 | 77.58% | 14,945 | 9.71 ms |

### 100,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 10,603 | 11.01 ms | 18.73 ms | 23.28 ms | 228 | 15746 | 0.00 | 6.000 |  | 0 |  |
| orm | 27,026 | 3.74 ms | 9.83 ms | 15.36 ms | 90 | 5889 | -0.02 | 2.000 |  | 0 |  |
| sql-cache | 30,532 | 1.89 ms | 13.98 ms | 19.11 ms | 81 | 5169 | 3.19 | 1.950 | 80.99% | 12,457 |  |
| orm-cache | 44,234 | 1.84 ms | 6.29 ms | 9.30 ms | 61 | 3882 | 0.10 | 1.190 | 81.00% | 12,452 |  |
| orm-local | 256,868 | 1.04 µs | 2.36 ms | 4.70 ms | 18 | 1024 | 1.14 | 0.189 | 81.08% | 12,400 |  |
| orm-local-checked | 47,938 | 1.74 ms | 5.80 ms | 8.62 ms | 55 | 3323 | 1.98 | 1.189 | 81.08% | 12,400 |  |
| orm-mixed | 34,190 | 1.90 ms | 6.41 ms | 9.25 ms | 70 | 4494 | 2.40 | 1.349 | 73.66% | 17,516 | 7.66 ms |
| orm-local-mixed | 91,485 | 1.00 µs | 2.93 ms | 6.60 ms | 22 | 1247 | -0.50 | 0.272 | 79.04% | 12,656 | 2.12 µs |
| orm-local-peer-mixed | 35,511 | 1.96 ms | 6.52 ms | 9.42 ms | 65 | 3912 | 3.89 | 1.346 | 73.99% | 17,299 | 6.89 ms |

### 1,000,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 10,331 | 11.12 ms | 19.00 ms | 23.60 ms | 228 | 15747 | -0.01 | 6.000 |  | 0 |  |
| orm | 28,887 | 3.57 ms | 8.85 ms | 14.56 ms | 90 | 5890 | 0.02 | 2.000 |  | 0 |  |
| sql-cache | 28,116 | 1.96 ms | 14.56 ms | 20.18 ms | 83 | 5318 | 3.26 | 2.000 | 80.00% | 13,106 |  |
| orm-cache | 44,533 | 1.77 ms | 6.29 ms | 9.28 ms | 62 | 3923 | 0.07 | 1.200 | 80.00% | 13,108 |  |
| orm-local | 289,608 | 1.00 µs | 2.61 ms | 5.04 ms | 19 | 1070 | 1.21 | 0.200 | 80.03% | 13,090 |  |
| orm-local-checked | 51,561 | 1.80 ms | 6.07 ms | 8.92 ms | 56 | 3367 | 2.07 | 1.200 | 80.03% | 13,090 |  |
| orm-hot | 60,095 | 1.45 ms | 4.99 ms | 7.66 ms | 48 | 2941 | -2.28 | 1.000 | 100.00% | 0 |  |
| orm-cold | 25,459 | 3.83 ms | 9.67 ms | 14.00 ms | 121 | 7936 | 11.54 | 2.000 | 0.00% | 65,536 |  |
| orm-local-hot | 5,344,097 | 1.83 µs | 3.46 µs | 4.29 µs | 5 | 161 | -11.47 | 0.000 | 100.00% | 0 |  |
| orm-local-cold | 57,924 | 1.47 ms | 4.97 ms | 7.43 ms | 75 | 4780 | 23.78 | 1.000 | 0.00% | 65,536 |  |
| orm-mixed | 34,966 | 1.93 ms | 6.32 ms | 9.17 ms | 70 | 4473 | -9.42 | 1.345 | 74.07% | 17,249 | 12.29 ms |
| orm-local-mixed | 75,365 | 1.04 µs | 2.91 ms | 6.25 ms | 23 | 1293 | -0.25 | 0.283 | 77.99% | 13,346 | 5.17 µs |
| orm-local-peer-mixed | 33,879 | 1.91 ms | 6.49 ms | 10.38 ms | 66 | 3931 | 3.87 | 1.350 | 73.56% | 17,580 | 9.10 ms |
| orm-local-sweep | 59,774 | 1.57 ms | 5.23 ms | 7.99 ms | 78 | 4551 | 25.44 | 1.000 | 0.00% | 1,000,000 |  |

### 1,000,000 users in 1,000 tenants

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,362 | 11.75 ms | 21.60 ms | 35.83 ms | 228 | 15748 | -0.02 | 6.000 |  | 0 |  |
| orm | 19,930 | 3.84 ms | 13.59 ms | 19.91 ms | 145 | 9391 | 0.32 | 2.835 |  | 0 |  |
| sql-cache | 29,555 | 1.96 ms | 14.68 ms | 21.20 ms | 83 | 5318 | 3.29 | 2.000 | 80.00% | 13,110 |  |
| orm-cache | 37,396 | 1.79 ms | 12.21 ms | 17.07 ms | 99 | 6294 | 0.07 | 1.762 | 80.00% | 13,109 |  |
| orm-local | 209,668 | 1.08 µs | 3.13 ms | 9.57 ms | 23 | 1363 | 3.58 | 0.276 | 80.03% | 13,090 |  |
| orm-local-checked | 44,090 | 1.81 ms | 6.69 ms | 11.40 ms | 60 | 3623 | 4.41 | 1.261 | 80.03% | 13,090 |  |
| orm-hot | 58,218 | 1.43 ms | 4.86 ms | 7.34 ms | 48 | 2941 | -2.28 | 1.000 | 100.00% | 0 |  |
| orm-cold | 19,465 | 5.69 ms | 11.45 ms | 15.89 ms | 203 | 13143 | 11.49 | 3.217 | 0.00% | 65,536 |  |
| orm-local-hot | 4,707,567 | 2.50 µs | 4.21 µs | 5.12 µs | 5 | 161 | -11.43 | 0.000 | 100.00% | 0 |  |
| orm-local-cold | 51,950 | 1.43 ms | 5.72 ms | 11.24 ms | 81 | 5045 | 26.13 | 1.076 | 0.00% | 65,536 |  |
| orm-mixed | 26,201 | 1.94 ms | 13.51 ms | 19.54 ms | 103 | 6530 | -10.76 | 1.851 | 79.89% | 13,437 | 26.45 ms |
| orm-local-mixed | 81,294 | 1.08 µs | 2.98 ms | 11.04 ms | 26 | 1498 | 3.44 | 0.339 | 80.03% | 13,346 | 3.46 µs |
| orm-local-peer-mixed | 32,933 | 1.80 ms | 7.02 ms | 13.38 ms | 64 | 3852 | 4.42 | 1.347 | 79.96% | 13,392 | 23.00 ms |
| orm-local-sweep | 50,389 | 1.85 ms | 6.33 ms | 9.97 ms | 77 | 4523 | 27.83 | 1.005 | 0.00% | 1,000,000 |  |

## Budgets and limits

At one million subjects in a single tenant the initial ORM path used six statements and 357 allocations per lookup. Profiling identified repeated graph loads and full-row reads. Reusing the compiled graph and projecting the revision and assigned roles reduced the original short run to 2.001 statements and 85 allocations per read.

The test allows two statements per uncached single-tenant ORM lookup plus five startup statements. It requires at least 70% effective hits for the skewed cache workload, at least 99% for prewarmed keys and zero for unique cold keys. Cached single-tenant reads must average at most 2.3 statements. Reads across many tenants have a six-statement ceiling on average. The single-writer path allows at most one statement per membership miss plus five per tenant and requires zero SQL for prewarmed users. A point query must return only the selected user's row in this dataset.

A separate SQLite benchmark over 1,000 members measured the following medians across three runs. Each iteration loads the same user's grants and checks one permission.

| Path | Time per lookup | Allocations |
| --- | ---: | ---: |
| SQL | 36.45 µs | 160 |
| SQL with a warm memory directory | 4.83 µs | 25 |
| ORM | 14.07 µs | 73 |
| ORM with a warm memory directory | 5.68 µs | 40 |
| PerUser with the default revision check | 5.58 µs | 34 |
| PerUser with SingleWriter | 491.6 ns | 5 |
| PerScope with SingleWriter | 80.72 ns | 0 |
| OnStartup with SingleWriter | 79.65 ns | 0 |
| In-memory editor | 61.75 ns | 0 |
| Pinned view | 16.6 ns | 0 |

A static single-role check over eight keys took 12.85 ns with zero allocations. A pinned view represents one revision. The in-memory editor keeps serialized history and grows with edits. Use persistent storage for large directories.

A committed ORM pool retains up to 256 compiled scope graphs. Each `NewCached` handle retains up to 4,096 scope graphs. Their sizes depend on role definitions. A concurrent edit can commit after a revision check. Recheck at the write boundary and coordinate the edit transaction when stronger serialization is required. Full history views and batch administration can load a whole scope. Keep request paths on targeted lookups and scoped membership edits.
