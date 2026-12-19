.PHONY: build test run-demo lint

build:
	go build -o bin/bridge ./cmd/bridge

test:
	go test ./...

run-demo:
	go run ./cmd/bridge --demo

lint:
	golangci-lint run
