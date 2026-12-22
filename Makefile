# Developer entry points. CI runs these same targets (.github/workflows/ci.yml).
# spike/ is throwaway evidence code with its own module and is excluded.

GO  ?= go
BIN := bin/guardpm
GOFILES = $(shell find . -name '*.go' -not -path './spike/*')

.PHONY: build dist test test-integration fmt-check vet clean

build:
	$(GO) build -o $(BIN) ./cmd/guardpm

# The release binary and its checksum (.github/workflows/release.yml).
VERSION ?= dev
dist:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath \
		-ldflags "-s -w -X github.com/yashraghav25/guardpm/internal/cli.version=$(VERSION)" \
		-o dist/guardpm-linux-amd64 ./cmd/guardpm
	cd dist && sha256sum guardpm-linux-amd64 > SHA256SUMS

fmt-check:
	@out="$$(gofmt -l $(GOFILES))"; \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...
	$(GO) vet -tags integration ./...

test: fmt-check vet
	$(GO) test -race ./...

# Needs Linux + bubblewrap; on Ubuntu 23.10+ also the AppArmor profile (spec D18).
test-integration:
	$(GO) test -race -tags integration -count=1 -v ./test/integration/...

clean:
	rm -rf bin dist
