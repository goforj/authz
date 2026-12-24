# Authorization lookup costs

Start with [per-user loading](administration.md#cache-active-members) for a large directory. With 64 active users in a scope of one million, `PerUser` read 64 assignments. Both bulk modes read one million. They could then resolve any member of that scope without another assignment query.

By default, each lookup checks the primary database for a new revision. Concurrent callers in the same tenant can share a query that starts after they arrive. With one million users and 128 readers in one tenant, the default served 156,062 lookups per second and averaged 0.228 SQL statements per lookup. Spreading those users across 1,000 tenants gave callers fewer opportunities to share queries. The default served 42,742 lookups per second and averaged 1.172 statements per lookup.

For the single tenant, `SingleWriter: true` served 163,847 lookups per second. Use that setting only if the same handle coordinates every write. An independent writer can otherwise revoke a role without the reader seeing the change.

## Reproduce the PostgreSQL run

Set `AUTHZ_POSTGRES_DSN` for a disposable PostgreSQL database whose user can create schemas. Run the following from the repository root.

```sh
AUTHZ_SCALE=long go -C examples/integrations test -timeout 15m -v -count=1 -run '^TestScale$' ./administration
go -C examples/integrations test -run '^$' -bench '^BenchmarkGrants$' -benchmem -benchtime=400ms -count=3 ./administration
go test -run '^$' -bench '^BenchmarkLookup$/^keys=8$/^stride=2$/^roles=1$/^device:0$/^bits$' -benchmem -benchtime=500ms -count=3 .
```

The [workload](../examples/integrations/administration/scale_test.go) creates a private schema with one role assignment per subject and drops it on exit. The long run uses 65,536 requests and 128 workers per case. The two sweeps each visit one million distinct users. For a shorter run, use `AUTHZ_SCALE=1` for 4,096 requests and 32 workers per case without the sweeps. Both runs cap the pool at 32 connections.

The PostgreSQL tables report the [baseline run](https://github.com/goforj/authz/blob/4284e8736323b09286d9f9360325a6d70c227312/docs/scale.md) with Go 1.27 on an Apple M4 Max, macOS arm64, PostgreSQL 16 in Docker, GoForj ORM v0.4.1 and GoForj Cache v0.10.2 with its memory driver. The user counts describe the stored population. Latency covers the grants lookup. Throughput includes the permission checks. Neither includes HTTP or sign-in.

## Loading 64 active members

Each run loads one scope, then repeats the same 64 lookups ten times. All 640 warm lookups used zero SQL statements with `SingleWriter: true`. The first `PerUser` pass issued five statements for the role graph and one point query per member. The bulk modes used one additional statement for the entire membership.

| Members in scope | Load | Startup | First 64 | SQL at startup | SQL on first pass | Assignment rows | Retained bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | PerUser | 20.25 µs | 12.76 ms | 0 | 69 | 64 | 48,416 |
| 1,000 | PerScope | 20.08 µs | 1.96 ms | 0 | 6 | 1,000 | 130,048 |
| 1,000 | OnStartup | 1.78 ms | 9.29 µs | 6 | 0 | 1,000 | 128,016 |
| 100,000 | PerUser | 12.50 µs | 18.25 ms | 0 | 69 | 64 | 26,424 |
| 100,000 | PerScope | 2.96 µs | 45.60 ms | 0 | 6 | 100,000 | 9,485,960 |
| 100,000 | OnStartup | 41.73 ms | 12.04 µs | 6 | 0 | 100,000 | 9,485,120 |
| 1,000,000 | PerUser | 23.50 µs | 15.10 ms | 0 | 69 | 64 | 26,248 |
| 1,000,000 | PerScope | 3.58 µs | 862.10 ms | 0 | 6 | 1,000,000 | 132,687,368 |
| 1,000,000 | OnStartup | 644.05 ms | 32.96 µs | 6 | 0 | 1,000,000 | 132,440,344 |

Each of the two sweeps evicted 934,464 keys and retained 65,536. The test checked the underlying cache after every eviction. This limit applies across scopes on one handle. A longer TTL or a higher limit can increase memory use. Bulk modes retain whole scopes and have no per-user limit.

## Throughput and revocation

In the skewed workload, four in five requests sample 64 hot users and the rest sample the full population. In the 1,000-tenant case those 64 users each belong to a different tenant. Every reader checks an allowed read and a denied write. The test verifies the final membership and audit counts.

The static and memory cases use the same subject sequence as the SQL and ORM cases. Setup runs before timing. The static directory maps subject IDs to tenants and resolves a fixed reader role. The memory store publishes one revision per tenant. Its cached variant uses the default checked per-user cache. For that variant the effective hit count is requests minus cache fills, including callers that shared a fill. Static and uncached memory cases have no grant cache.

The memory store limits each encoded revision to 4 MiB. The single-tenant million-user case checks that the oversized snapshot fails with `rbac.ErrInvalid` and commits no roles, assignments or revision. The 1,000-tenant case fits because each snapshot has 1,000 assignments. Use persistent storage when a single scope can outgrow the snapshot limit.

- `sql` and `orm` use persistent stores directly. The `-cache` variants use `WithCache` with revision-checked grants.
- `sql-local-checked` and `orm-local-checked` use `NewCached` with the default primary revision check. The hot and peer-write cases use the same settings.
- `orm-local` uses `NewCached` with `PerUser` and `SingleWriter: true`. The `-checked`, `-checked-hot` and `-peer-mixed` variants use the default primary revision check.
- `-hot` uses only 64 prewarmed users. `-cold` and `-sweep` start empty and visit each selected user once.
- `-mixed` runs one writer alongside the readers. It assigns and removes a temporary membership 128 times in the long run and eight times in the short run. In `-peer-mixed` the writer uses a separate, uncached handle. Every check immediately after a committed removal must deny access.

Hits count reader lookups that avoided membership SQL, including concurrent callers that shared a fill. SQL and fills include writer traffic. The last column measures how long the slowest first check after removal took to return a denial. Every such check denied access. The heap columns here and above show the change in process heap after garbage collection. Collection of earlier objects can cause negative deltas.

### 1,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,627 | 11.81 ms | 20.44 ms | 27.32 ms | 228 | 15803 | 2.82 | 6.000 |  | 0 |  |
| orm | 26,301 | 3.80 ms | 9.72 ms | 15.32 ms | 90 | 5890 | 0.04 | 2.000 |  | 0 |  |
| sql-cache | 48,718 | 1.60 ms | 6.47 ms | 12.34 ms | 43 | 2472 | 0.40 | 1.082 | 98.36% | 1,077 |  |
| orm-cache | 63,057 | 1.48 ms | 4.97 ms | 7.46 ms | 49 | 3026 | 0.10 | 1.017 | 98.34% | 1,088 |  |
| orm-local | 1,959,110 | 1.13 µs | 18.83 µs | 2.15 ms | 6 | 241 | 0.16 | 0.015 | 98.47% | 1,000 |  |
| orm-local-checked | 338,036 | 345.67 µs | 611.42 µs | 961.71 µs | 7 | 301 | 0.24 | 0.045 | 98.47% | 1,000 |  |
| orm-mixed | 33,806 | 1.83 ms | 6.24 ms | 8.92 ms | 65 | 4135 | 3.12 | 1.275 | 81.07% | 12,662 | 7.60 ms |
| orm-local-mixed | 92,285 | 1.04 µs | 12.00 µs | 2.35 ms | 8 | 383 | -2.73 | 0.080 | 98.31% | 1,256 | 23.38 µs |
| orm-local-peer-mixed | 61,425 | 539.58 µs | 1.68 ms | 2.69 ms | 27 | 1614 | 5.54 | 0.365 | 76.66% | 15,551 | 3.12 ms |

### 100,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,665 | 11.72 ms | 20.55 ms | 26.87 ms | 228 | 15748 | 0.01 | 6.000 |  | 0 |  |
| orm | 28,778 | 3.47 ms | 8.43 ms | 11.95 ms | 90 | 5891 | -0.00 | 2.000 |  | 0 |  |
| sql-cache | 29,574 | 1.92 ms | 14.05 ms | 19.59 ms | 82 | 5186 | 3.17 | 1.950 | 81.00% | 12,453 |  |
| orm-cache | 40,464 | 1.94 ms | 6.91 ms | 11.82 ms | 62 | 3897 | 0.06 | 1.190 | 81.00% | 12,453 |  |
| orm-local | 246,821 | 959 ns | 2.91 ms | 5.72 ms | 19 | 1062 | 1.17 | 0.189 | 81.08% | 12,400 |  |
| orm-local-checked | 125,912 | 854.58 µs | 2.08 ms | 3.61 ms | 19 | 1105 | 1.97 | 0.218 | 81.08% | 12,400 |  |
| orm-mixed | 31,270 | 1.82 ms | 6.45 ms | 9.75 ms | 70 | 4496 | 2.29 | 1.344 | 74.17% | 17,182 | 6.92 ms |
| orm-local-mixed | 80,971 | 958 ns | 2.51 ms | 5.42 ms | 23 | 1286 | -0.40 | 0.273 | 79.06% | 12,656 | 2.50 µs |
| orm-local-peer-mixed | 65,181 | 732.58 µs | 2.00 ms | 2.82 ms | 28 | 1642 | 3.66 | 0.363 | 75.31% | 16,437 | 3.00 ms |

### 1,000,000 users in one tenant

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,651 | 11.81 ms | 20.78 ms | 27.34 ms | 228 | 15748 | -0.01 | 6.000 |  | 0 |  |
| orm | 30,103 | 3.39 ms | 8.20 ms | 11.30 ms | 90 | 5890 | 0.03 | 2.000 |  | 0 |  |
| sql-cache | 30,146 | 1.91 ms | 14.01 ms | 19.19 ms | 84 | 5344 | 3.23 | 2.000 | 80.00% | 13,106 |  |
| orm-cache | 48,834 | 1.87 ms | 6.41 ms | 9.74 ms | 63 | 3949 | 0.10 | 1.200 | 80.00% | 13,105 |  |
| orm-local | 163,847 | 958 ns | 2.82 ms | 5.55 ms | 19 | 1109 | 1.20 | 0.200 | 80.03% | 13,090 |  |
| orm-local-checked | 156,062 | 666.17 µs | 1.61 ms | 2.88 ms | 20 | 1149 | 1.99 | 0.228 | 80.03% | 13,090 |  |
| orm-hot | 56,971 | 1.57 ms | 5.40 ms | 8.46 ms | 48 | 2942 | -2.32 | 1.000 | 100.00% | 0 |  |
| orm-cold | 28,105 | 3.59 ms | 8.73 ms | 12.48 ms | 124 | 8053 | 11.52 | 2.000 | 0.00% | 65,536 |  |
| orm-local-hot | 4,709,103 | 2.29 µs | 4.54 µs | 5.58 µs | 5 | 161 | -11.47 | 0.000 | 100.00% | 0 |  |
| orm-local-checked-hot | 347,074 | 303.13 µs | 502.79 µs | 895.54 µs | 6 | 227 | 0.06 | 0.029 | 100.00% | 0 |  |
| orm-local-cold | 55,769 | 1.51 ms | 5.13 ms | 7.85 ms | 79 | 4981 | 23.78 | 1.000 | 0.00% | 65,536 |  |
| orm-mixed | 33,612 | 1.88 ms | 6.25 ms | 9.03 ms | 70 | 4434 | -9.76 | 1.333 | 75.27% | 16,466 | 6.10 ms |
| orm-local-mixed | 84,405 | 958 ns | 2.92 ms | 6.43 ms | 24 | 1350 | 0.10 | 0.286 | 77.76% | 13,346 | 2.46 µs |
| orm-local-peer-mixed | 59,099 | 693.79 µs | 1.84 ms | 2.56 ms | 28 | 1640 | 3.58 | 0.362 | 75.37% | 16,397 | 3.79 ms |
| orm-local-sweep | 56,230 | 1.67 ms | 5.60 ms | 8.57 ms | 82 | 4752 | 25.44 | 1.000 | 0.00% | 1,000,000 |  |

### 1,000,000 users in 1,000 tenants

| Path | Reads/s | p50 | p95 | p99 | Allocs/read | B/read | Heap MiB | SQL/read | Hits | Fills | After revoke |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sql | 9,856 | 11.81 ms | 20.54 ms | 26.45 ms | 228 | 15753 | -0.00 | 6.000 |  | 0 |  |
| orm | 17,980 | 4.55 ms | 14.81 ms | 20.61 ms | 147 | 9479 | 0.29 | 2.846 |  | 0 |  |
| sql-cache | 26,621 | 1.97 ms | 15.08 ms | 21.66 ms | 84 | 5341 | 3.29 | 2.000 | 79.99% | 13,111 |  |
| orm-cache | 34,875 | 1.89 ms | 13.04 ms | 18.49 ms | 101 | 6350 | 0.08 | 1.767 | 79.99% | 13,112 |  |
| orm-local | 213,748 | 1.08 µs | 2.73 ms | 9.03 ms | 24 | 1407 | 3.86 | 0.276 | 80.03% | 13,090 |  |
| orm-local-checked | 42,742 | 1.90 ms | 6.27 ms | 10.80 ms | 59 | 3506 | 4.81 | 1.172 | 80.03% | 13,090 |  |
| orm-hot | 62,556 | 1.47 ms | 5.01 ms | 7.50 ms | 48 | 2941 | -2.30 | 1.000 | 100.00% | 0 |  |
| orm-cold | 16,460 | 6.54 ms | 13.05 ms | 20.40 ms | 201 | 12919 | 11.51 | 3.126 | 0.00% | 65,536 |  |
| orm-local-hot | 5,180,626 | 1.92 µs | 3.96 µs | 5.12 µs | 5 | 161 | -11.43 | 0.000 | 100.00% | 0 |  |
| orm-local-checked-hot | 59,351 | 1.32 ms | 3.65 ms | 5.74 ms | 36 | 2077 | 0.06 | 0.809 | 100.00% | 0 |  |
| orm-local-cold | 50,722 | 1.63 ms | 6.26 ms | 11.90 ms | 85 | 5249 | 26.41 | 1.076 | 0.00% | 65,536 |  |
| orm-mixed | 26,011 | 1.74 ms | 12.51 ms | 18.46 ms | 105 | 6606 | -10.75 | 1.860 | 79.91% | 13,419 | 210.27 ms |
| orm-local-mixed | 70,436 | 1.08 µs | 3.13 ms | 10.33 ms | 26 | 1545 | 3.79 | 0.339 | 80.03% | 13,346 | 4.54 µs |
| orm-local-peer-mixed | 32,436 | 1.65 ms | 6.31 ms | 13.11 ms | 63 | 3763 | 4.79 | 1.271 | 79.93% | 13,406 | 15.30 ms |
| orm-local-sweep | 55,981 | 1.68 ms | 5.62 ms | 8.65 ms | 81 | 4724 | 28.09 | 1.005 | 0.00% | 1,000,000 |  |

## Editing two members

Use `store.Scope(scope).As(actor).Apply(ctx, revision, changes...)` to change several assignments in one revision. SQL and ORM load up to 500 distinct member IDs per assignment query. A member can have several roles, so a query can return more rows than IDs.

The `batch-edit` check changes the roles of two existing members through SQL and restores both through ORM. Each adapter must read exactly two rows in one assignment query, even in a scope of one million members. The other adapter verifies both decisions and checks that a third member kept their original permission. The workload counts audit revisions after both edits.

To run just this check against the disposable PostgreSQL database, use `AUTHZ_SCALE=1 go -C examples/integrations test -run '^TestScale$/^1000000-users-1-tenants$/^batch-edit$' -v -count=1 ./administration`. Look for `assignment_queries=1 assignment_rows=2` for both adapters.

### SQLite role transfers

[`BenchmarkBatchEdit`](../examples/integrations/administration/benchmark_test.go) transfers the same role back and forth between two members. The [earlier editor](https://github.com/goforj/authz/blob/0ffa607af3b9e4b5a330c939006976f3fd8c7dcc/rbac/scope.go) loaded every assignment when the batch named two members. The [updated editor](https://github.com/goforj/authz/blob/62d023024b088521d5e38401aa4ec9766189d00c/rbac/scope.go) reads just those two memberships.

| Adapter | Members | Earlier time | Updated time | Earlier bytes per edit | Updated bytes per edit |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQL | 1,000 | 1.01 ms | 94 µs | 852,029 | 21,944 |
| SQL | 10,000 | 10.05 ms | 96 µs | 6,987,572 | 22,132 |
| ORM | 1,000 | 1.24 ms | 129 µs | 1,030,640 | 38,904 |
| ORM | 10,000 | 12.04 ms | 162 µs | 10,249,718 | 39,020 |

These are medians from five runs on the same M4 Max using Go 1.27 and in-memory SQLite. Each run used 20 transfers to keep the revision histories comparable. The same benchmark ran on both revisions in alternating order. To measure the current checkout, run the following from the repository root.

```sh
go -C examples/integrations test -run '^$' -bench '^BenchmarkBatchEdit$' -benchmem -benchtime=20x -count=5 ./administration
```

Small workspaces saw little change in elapsed time. With ten members and 400 transfers per run, the ORM median across 12 runs went from 166 µs to 170 µs. Allocations fell from 745 to 675 per edit.

## Budgets and limits

At one million subjects in a single tenant the initial ORM path used six statements and 357 allocations per lookup. Profiling identified repeated graph loads and full-row reads. Reusing the compiled graph and projecting the revision and assigned roles reduced the original short run to 2.001 statements and 85 allocations per read.

The test allows two statements per uncached single-tenant ORM lookup plus five startup statements. It requires at least 70% effective hits for the skewed cache workload, at least 99% for prewarmed keys and zero for unique cold keys. Cached single-tenant reads must average at most 2.3 statements. Reads across many tenants have a six-statement ceiling on average. A point query must return only the selected user's row in this dataset.

For prewarmed users the default must issue primary revision queries, with at most one statement per lookup and no assignment reads. The [concurrency tests](../rbac/revisions_test.go) check that a request arriving after a revocation cannot reuse a query that started before the change. The single-writer path allows at most one statement per membership miss plus five per tenant and requires zero SQL for prewarmed users.

A separate SQLite benchmark over 1,000 members measured the following medians across three runs. Each iteration loads the same user's grants and checks one permission.

| Path | Time per lookup | Allocations |
| --- | ---: | ---: |
| SQL | 36.39 µs | 160 |
| SQL with a warm memory directory | 4.58 µs | 25 |
| ORM | 13.92 µs | 73 |
| ORM with a warm memory directory | 5.59 µs | 40 |
| PerUser with the default revision check | 5.63 µs | 35 |
| PerUser with SingleWriter | 485.7 ns | 5 |
| PerScope with SingleWriter | 80.32 ns | 0 |
| OnStartup with SingleWriter | 79.52 ns | 0 |
| In-memory editor | 62.15 ns | 0 |
| Pinned view | 17.26 ns | 0 |

A static single-role check over eight keys took 12.86 ns with zero allocations. A pinned view represents one revision. The in-memory editor keeps serialized history and grows with edits. Use persistent storage for large directories.

A committed SQL or ORM store retains up to 1,024 compiled scope graphs. Each `NewCached` handle retains up to 4,096 scope graphs. Their sizes depend on role definitions. A concurrent edit can commit after a revision check. Recheck at the write boundary and coordinate the edit transaction when stronger serialization is required. `Store.Read`, `Store.At`, `Store.Apply` and role deletion load a whole scope. For an assignment batch, use the [scoped editor](administration.md#single-edits-and-batches).
