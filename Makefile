.PHONY: all deps test race vet fmt lint build run clean

all: vet test build

deps:
	go mod tidy

test:
	go test ./...

# The cancellation tests coordinate goroutines across the client, the gateway
# and a fake upstream. Run them under the race detector before trusting them.
race:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

lint: fmt vet

build:
	go build -o bin/tsgate ./cmd/tsgate

run: build
	./bin/tsgate -config config.json

clean:
	rm -rf bin tsnet-state tsgate-audit.jsonl
