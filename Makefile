.PHONY: all build test eval check demo clean

all: check

build:
	go build -o bin/custody ./cmd/custody
	go build -o bin/custody-eval ./cmd/custody-eval

test:
	go test ./...

eval: build
	./bin/custody-eval --scenarios evals/scenarios

# what ci runs; the eval harness is a gate, not a report
check: build
	go vet ./...
	go test ./...
	./bin/custody-eval --scenarios evals/scenarios

demo: build
	./scripts/demo.sh

clean:
	rm -rf bin
