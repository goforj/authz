.PHONY: test
test:
	go vet ./...
	go -C examples vet ./...
	go -C examples test -race ./...
	go test -race -count=1 -coverprofile=coverage.out ./...
	awk 'NR>1 {total+=$$2; if ($$3>0) covered+=$$2} END {print covered "/" total " statements"; exit !(total>0 && total==covered)}' coverage.out

.PHONY: integrations
integrations:
	go -C examples/integrations vet ./...
	go -C examples/integrations test -race -count=1 ./...
	python3 scripts/examples.py

.PHONY: generate check-generated
generate:
	python3 -B scripts/readme.py

check-generated:
	python3 -B scripts/readme.py --check
	python3 -B scripts/test_check_example.py
