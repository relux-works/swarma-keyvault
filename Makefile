SHELL := /bin/sh
BUILD_DIR ?= /tmp/vaultward-bin

.PHONY: help spec-sync validate vet test test-confined build

help:
	@printf 'VaultWard (swarma-keyvault) targets:\n'
	@printf '  spec-sync      Sync published Axiloom knowledge into .spec/ and commit\n'
	@printf '  validate       Run strict Axiloom board validation\n'
	@printf '  vet            Run go vet across all packages (skip live Keychain)\n'
	@printf '  test           Run fast offline Go unit/conformance tests\n'
	@printf '  test-confined  Run full confined -race suite (sandbox-exec, no Keychain)\n'
	@printf '  build          Build Go CLI binaries into BUILD_DIR (default: %s)\n' "$(BUILD_DIR)"

# Never hand-edit or hand-merge .spec/; resolve .spec/ conflicts solely via make spec-sync.
spec-sync:
	axiloom spec sync --commit

validate:
	axiloom validate --strict

vet:
	MAC_KEYVAULT_SKIP_KEYCHAIN=1 go vet ./...

test:
	MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -count=1 ./internal/owneridentity ./internal/seallinkauth ./internal/grants ./internal/mugrant

test-confined:
	./scripts/keyvault-test-confined.sh -race -count=1 ./...

build:
	mkdir -p "$(BUILD_DIR)"
	go build -o "$(BUILD_DIR)/" ./cmd/mac-keyvault ./cmd/swarma-keyvault ./cmd/mac-keyvault-kek ./cmd/keyvault-seed ./cmd/mu-interop-vectors
