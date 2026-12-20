module github.com/goforj/authz/rbac/ormrbac

go 1.27.0

require (
	github.com/goforj/authz v0.2.1-0.20261220203804-63f772a09649
	github.com/mattn/go-sqlite3 v1.14.53
	goforj.dev/orm v0.4.1
)

replace github.com/goforj/authz => ../..
