#!/bin/sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
GOBIN="$work" go install goforj.dev/orm/cmd/ormgen@v0.4.0
sqlite3 "$work/schema.db" < internal/records/schema.sql
ORM_DATABASE="$work/schema.db" "$work/ormgen" sync -native -dir internal/records "$@"
