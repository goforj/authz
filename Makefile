check_coverage = awk 'NR>1 {total+=$$2; if ($$3>0) covered+=$$2} END {print covered "/" total " statements"; exit !(total>0 && total==covered)}'

.PHONY: test
test:
	go vet ./...
	go -C examples vet ./...
	go -C examples test -race ./...
	go test -race -count=1 -coverprofile=coverage.out ./...
	$(check_coverage) coverage.out

.PHONY: integrations
integrations:
	sh rbac/ormrbac/generate.sh -check
	go -C rbac/ormrbac vet ./...
	go -C rbac/ormrbac test -race -count=1 -coverpkg=github.com/goforj/authz/rbac/ormrbac -coverprofile=coverage.out ./...
	$(check_coverage) rbac/ormrbac/coverage.out
	go -C examples/integrations vet ./...
	go -C examples/integrations test -race -count=1 ./...
	python3 scripts/examples.py

.PHONY: generate check-generated
generate:
	python3 -B scripts/readme.py

check-generated:
	python3 -B scripts/readme.py --check
	python3 -B scripts/test_check_example.py
