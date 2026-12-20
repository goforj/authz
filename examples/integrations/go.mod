module github.com/goforj/authz/examples/integrations

go 1.27.0

replace github.com/goforj/authz => ../..

require (
	github.com/casbin/casbin/v2 v2.135.0
	github.com/go-sql-driver/mysql v1.11.0
	github.com/goforj/auth v0.0.0-20261210210251-9d3b0f8df938
	github.com/goforj/authz v0.2.1-0.20261220083105-bd103e1538e4
	github.com/goforj/authz/rbac/ormrbac v0.0.0
	github.com/jackc/pgx/v5 v5.13.0
	github.com/mattn/go-sqlite3 v1.14.53
	github.com/redis/go-redis/v9 v9.22.0
	goforj.dev/cache v0.7.0
	goforj.dev/cache/driver/rediscache v0.7.0
	goforj.dev/orm v0.4.1
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/bmatcuk/doublestar/v4 v4.6.1 // indirect
	github.com/casbin/govaluate v1.3.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/patrickmn/go-cache v2.1.0+incompatible // indirect
	go.uber.org/atomic v1.12.0 // indirect
	goforj.dev/cache/cachecore v0.7.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/goforj/authz/rbac/ormrbac => ../../rbac/ormrbac
