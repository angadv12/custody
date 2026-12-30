.PHONY: all build test eval check demo bench clean

all: check

build:
	go build -o bin/custody ./cmd/custody
	go build -o bin/custody-eval ./cmd/custody-eval

test:
	go test -race ./...

eval: build
	./bin/custody-eval --scenarios evals/scenarios

# what ci runs; the eval harness is a gate, not a report
check: build
	go vet ./...
	go test -race ./...
	./bin/custody-eval --scenarios evals/scenarios

demo: build
	./scripts/demo.sh

bench:
	go test -run='^$$' -bench=. -benchmem ./internal/merkle ./internal/checkpoint \
		./internal/verify ./internal/policy ./internal/audit ./internal/signer

clean:
	rm -rf bin
