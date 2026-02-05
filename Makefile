VERSION=$(shell git describe --tags --candidates=1 --dirty)
BUILD_FLAGS=-ldflags="-s -w -X main.Version=$(VERSION)" -trimpath
CERT_ID ?= Developer ID Application: ByteNess (R)
SRC=$(shell find . -name '*.go') go.mod
INSTALL_DIR ?= ~/bin
.PHONY: binaries clean release install snapshot run coverage coverage-report coverage-check test-coverage test-security test-security-verbose test-all

ifeq ($(shell uname), Darwin)
sentinel: $(SRC)
	go build -ldflags="-s -w -X main.Version=$(VERSION)" -o $@ ./cmd/sentinel
	codesign --options runtime --timestamp --sign "$(CERT_ID)" $@
else
sentinel: $(SRC)
	go build -ldflags="-s -w -X main.Version=$(VERSION)" -o $@ ./cmd/sentinel
endif

install: sentinel
	mkdir -p $(INSTALL_DIR)
	rm -f $(INSTALL_DIR)/sentinel
	cp -a ./sentinel $(INSTALL_DIR)/sentinel

binaries: sentinel-darwin-amd64 sentinel-darwin-arm64 sentinel-linux-amd64 sentinel-linux-arm64
dmgs: sentinel-darwin-amd64.dmg sentinel-darwin-arm64.dmg

clean:
	rm -rf ./sentinel ./sentinel-*-* ./lambda-tvm-linux-amd64 ./SHA256SUMS dist/ coverage.out coverage.html

snapshot: clean ## Build local snapshot
	goreleaser build --clean --snapshot --single-target

run:
	go run ./cmd/sentinel

test: ## Run tests
	go test -v ./...

fmt: **/*.go ## Formt Golang code
	go fmt ./...

lint:
	golint ./...

vet:
	go vet -all ./...

coverage: ## Generate coverage profile and HTML report
	go test -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

coverage-report: ## Display per-package coverage summary
	@go test -cover ./... 2>&1 | grep -E "^(ok|---|\?)" | sort

coverage-check: ## Check coverage meets threshold (80% for Sentinel packages)
	@./scripts/coverage.sh

test-coverage: coverage coverage-check ## Run tests with coverage enforcement

test-security: ## Run security regression tests
	@./scripts/security-test.sh

test-security-verbose: ## Run security tests with verbose output
	@./scripts/security-test.sh -v

test-all: test test-security ## Run all tests including security regression

release: binaries SHA256SUMS

	@echo "\nTo create a new release run:\n\n    gh release create --title $(VERSION) $(VERSION) \
	sentinel-darwin-amd64.dmg \
	sentinel-darwin-arm64.dmg \
	sentinel-linux-amd64 \
	sentinel-linux-arm64 \
	SHA256SUMS\n"

	@echo "\nTo update homebrew-cask run:\n\n    brew bump-cask-pr --version $(shell echo $(VERSION) | sed 's/v\(.*\)/\1/') sentinel\n"

macos-latest: sentinel-darwin-amd64 sentinel-darwin-arm64

sentinel-darwin-amd64: $(SRC)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=1 SDKROOT=$(shell xcrun --sdk macosx --show-sdk-path) go build $(BUILD_FLAGS) -o $@ ./cmd/sentinel

sentinel-darwin-arm64: $(SRC)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 SDKROOT=$(shell xcrun --sdk macosx --show-sdk-path) go build $(BUILD_FLAGS) -o $@ ./cmd/sentinel

sentinel-linux-amd64: $(SRC)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=1 go build $(BUILD_FLAGS) -o $@ ./cmd/sentinel

sentinel-linux-arm64: $(SRC)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=1 CC=aarch64-linux-gnu-gcc go build $(BUILD_FLAGS) -o $@ ./cmd/sentinel

sentinel-darwin-amd64.dmg: sentinel-darwin-amd64
	./bin/create-dmg sentinel-darwin-amd64 $@

sentinel-darwin-arm64.dmg: sentinel-darwin-arm64
	./bin/create-dmg sentinel-darwin-arm64 $@

SHA256SUMS: binaries dmgs
	shasum -a 256 \
	  sentinel-darwin-amd64.dmg \
	  sentinel-darwin-arm64.dmg \
	  sentinel-linux-amd64 \
	  sentinel-linux-arm64 \
	    > $@
