.PHONY: build test run-demo lint

build:
	go build -o bin/shipernetes ./cmd/shipernetes

test:
	go test ./...

run-demo:
	go run ./cmd/shipernetes --demo

lint:
	golangci-lint run
