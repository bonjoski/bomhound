.PHONY: all build test clean run deps help

BINARY_NAME=bomhound
BUILD_DIR=bin
OUTPUT_DIR=output

GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%d" 2>/dev/null || echo "unknown")
LDFLAGS = -X github.com/bonjoski/bomhound/pkg/bomhound.GitCommit=$(GIT_COMMIT) -X github.com/bonjoski/bomhound/pkg/bomhound.BuildDate=$(BUILD_DATE)

all: build

build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/bomhound

test:
	@echo "Running tests..."
	go test -v -cover ./...

clean:
	@echo "Cleaning up..."
	rm -rf $(BUILD_DIR) $(OUTPUT_DIR) output-batch output-improved output-optimized

run: build
	@echo "Running $(BINARY_NAME)..."
	./$(BUILD_DIR)/$(BINARY_NAME)

deps:
	@echo "Downloading dependencies..."
	go mod tidy
	go mod download

GOPATH=$(shell go env GOPATH)

vulncheck:
	@echo "Running vulnerability check..."
	@command -v $(GOPATH)/bin/govulncheck >/dev/null 2>&1 || { \
		echo "Installing govulncheck..."; \
		go install golang.org/x/vuln/cmd/govulncheck@latest; \
	}
	$(GOPATH)/bin/govulncheck ./...

lint:
	@echo "Running linter..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	elif [ -x "$(GOPATH)/bin/golangci-lint" ]; then \
		"$(GOPATH)/bin/golangci-lint" run ./...; \
	else \
		echo "Installing golangci-lint v2.16.0..."; \
		go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 && \
		"$(GOPATH)/bin/golangci-lint" run ./...; \
	fi

help:
	@echo "Available targets:"
	@echo "  build       - Build the application"
	@echo "  test        - Run tests with coverage"
	@echo "  clean       - Remove build artifacts and output directories"
	@echo "  run         - Build and run the application"
	@echo "  deps        - Download dependencies"
	@echo "  vulncheck   - Run vulnerability check (installs govulncheck if missing)"
	@echo "  lint        - Run linter (installs golangci-lint if missing)"
