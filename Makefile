GO ?= go
GOLANGCI_LINT ?= golangci-lint

.PHONY: check fmt vet build lint test acceptance policy

# The one command that means "it passes". CI runs exactly this.
check: fmt vet build lint test acceptance policy

fmt:
	@test -z "$$($(GO)fmt -l $$(find . -name '*.go' -not -path './.git/*'))"

vet:
	$(GO) vet ./...

build:
	$(GO) build ./...

lint:
	$(GOLANGCI_LINT) run

test:
	$(GO) test -race ./...

acceptance:
	$(GO) test -race ./internal/accept

policy:
	$(GO) run ./cmd/agentgate policy test --dir policies
