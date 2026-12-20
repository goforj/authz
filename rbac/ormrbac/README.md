# GoForj ORM role storage

Use this module with Go 1.27 and GoForj ORM. The parent authorization library remains independent of ORM and supports Go 1.24. Go selects the matching parent dependency when you install the nested module. To try the adapter before its first tag, use this revision.

```sh
go get github.com/goforj/authz/rbac/ormrbac@eab8e9067dad
```

## Open a store

Import `github.com/goforj/authz/rbac/ormrbac` and `goforj.dev/orm`. Pass your existing database pool to the adapter.

```go
roles, err := ormrbac.Open(pool, orm.Config{Dialect: orm.Postgres}, "authz_")
if err != nil {
    return err
}
return roles.Migrate(ctx)
```

Run migration during deployment. Generated Projects already own the seven tables through their migrations. Use one owner for schema changes. The adapter borrows the pool and uses its primary for authorization. Keep the original table prefix when moving from SQL.

Use `roles.Scope("north").As("provisioner")` only after checking the editor's authority. Use [revision-checked edits](../../docs/administration.md#authorize-an-edit) when the editor's permissions can change. Resolve a single user with `roles.Grants(ctx, scope, subject)`. A full `Read` loads all members.

## Share a transaction

Assign the new account to an existing role in the transaction that provisions it. Return the assignment error to roll back both changes.

```go
return db.Transaction(ctx, func(tx orm.DB) error {
    subject, err := createAccount(ctx, tx)
    if err != nil {
        return err
    }
    return ormrbac.New(tx).Scope(workspace).As(operator).Assign(ctx, subject, "reader")
})
```

The outer transaction owns commit and rollback. Borrowed sessions use Project migrations and reject shared caches. Configure a routed ORM session yourself before passing it to `New`. A policy or a before or after hook can make the visible rows depend on the caller. With any of those configured, `Open` runs each lookup through ORM and rejects `WithCache`. Logging and observation alone still allow caching. See [cache consistency and measured costs](../../docs/scale.md).

Run `sh rbac/ormrbac/generate.sh` from the repository root after changing the schema or model definitions. The generator uses SQLite and the pinned ormgen release. Run it again with `-check` to verify the generated queries.
