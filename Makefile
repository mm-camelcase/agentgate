GO ?= go
GOLANGCI_LINT ?= golangci-lint

.PHONY: check fmt vet lint test acceptance

check: fmt vet lint test acceptance

fmt:
	@test -z "$$($(GO)fmt -l $$(find . -name '*.go' -not -path './.git/*'))"

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run

test:
	$(GO) test -race ./...

acceptance:
	$(GO) test -race ./internal/accept
