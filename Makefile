# Makefile for 0eMG! Performance Optimization

# Build variables
BINARY_NAME=oemg
VERSION=$(shell git describe --tags --always --dirty)
BUILD_TIME=$(shell date -u '+%Y-%m-%d_%H:%M:%S')
LDFLAGS=-s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME)

# Go build flags
OPTIMIZED_FLAGS=-ldflags="$(LDFLAGS)" -gcflags="-N -l"
DEBUG_FLAGS=-gcflags="-N -l"
RACE_FLAGS=-race

# Default target
.PHONY: all
all: optimized

# Optimized build for production
.PHONY: optimized
optimized:
	@echo "Building optimized binary..."
	go build $(OPTIMIZED_FLAGS) -o $(BINARY_NAME) .
	@echo "Binary size: $$(du -h $(BINARY_NAME) | cut -f1)"

# Debug build for development
.PHONY: debug
debug:
	@echo "Building debug binary..."
	go build $(DEBUG_FLAGS) -o $(BINARY_NAME)-debug .
	@echo "Debug binary size: $$(du -h $(BINARY_NAME)-debug | cut -f1)"

# Race detection build
.PHONY: race
race:
	@echo "Building with race detection..."
	go build $(RACE_FLAGS) -o $(BINARY_NAME)-race .

# Profile build for performance analysis
.PHONY: profile
profile:
	@echo "Building with profiling enabled..."
	go build -ldflags="$(LDFLAGS)" -gcflags="-N -l" -tags=profile -o $(BINARY_NAME)-profile .

# Cross-platform builds
.PHONY: cross-build
cross-build:
	@echo "Building for multiple platforms..."
	GOOS=linux GOARCH=amd64 go build $(OPTIMIZED_FLAGS) -o $(BINARY_NAME)-linux-amd64 .
	GOOS=windows GOARCH=amd64 go build $(OPTIMIZED_FLAGS) -o $(BINARY_NAME)-windows-amd64.exe .
	GOOS=darwin GOARCH=amd64 go build $(OPTIMIZED_FLAGS) -o $(BINARY_NAME)-darwin-amd64 .
	GOOS=darwin GOARCH=arm64 go build $(OPTIMIZED_FLAGS) -o $(BINARY_NAME)-darwin-arm64 .
	@echo "Cross-platform build complete"

# Performance benchmarking
.PHONY: benchmark
benchmark: optimized
	@echo "Running performance benchmark..."
	@./benchmark.sh

# Performance comparison
.PHONY: compare
compare:
	@echo "Building both optimized and debug versions for comparison..."
	@$(MAKE) optimized
	@$(MAKE) debug
	@echo "Optimized binary size: $$(du -h $(BINARY_NAME) | cut -f1)"
	@echo "Debug binary size: $$(du -h $(BINARY_NAME)-debug | cut -f1)"
	@echo "Size reduction: $$(echo "scale=2; (1 - $$(stat -c%s $(BINARY_NAME)) / $$(stat -c%s $(BINARY_NAME)-debug)) * 100" | bc -l)%"

# Clean build artifacts
.PHONY: clean
clean:
	@echo "Cleaning build artifacts..."
	rm -f $(BINARY_NAME) $(BINARY_NAME)-debug $(BINARY_NAME)-race $(BINARY_NAME)-profile
	rm -f $(BINARY_NAME)-linux-amd64 $(BINARY_NAME)-windows-amd64.exe
	rm -f $(BINARY_NAME)-darwin-amd64 $(BINARY_NAME)-darwin-arm64
	@echo "Clean complete"

# Test build
.PHONY: test
test:
	@echo "Running tests..."
	go test -v ./...

# Install dependencies
.PHONY: deps
deps:
	@echo "Installing dependencies..."
	go mod download
	go mod verify
	@echo "Dependencies installed"

# Format code
.PHONY: fmt
fmt:
	@echo "Formatting code..."
	go fmt ./...

# Lint code
.PHONY: lint
lint:
	@echo "Linting code..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not found, skipping linting"; \
	fi

# Show help
.PHONY: help
help:
	@echo "Available targets:"
	@echo "  all          - Build optimized binary (default)"
	@echo "  optimized    - Build optimized binary for production"
	@echo "  debug        - Build debug binary"
	@echo "  race         - Build with race detection"
	@echo "  profile      - Build with profiling enabled"
	@echo "  cross-build  - Build for multiple platforms"
	@echo "  benchmark    - Run performance benchmark"
	@echo "  compare      - Compare optimized vs debug binary sizes"
	@echo "  clean        - Clean build artifacts"
	@echo "  test         - Run tests"
	@echo "  deps         - Install dependencies"
	@echo "  fmt          - Format code"
	@echo "  lint         - Lint code"
	@echo "  help         - Show this help"

# Performance analysis targets
.PHONY: cpu-profile
cpu-profile: profile
	@echo "Running CPU profile..."
	@./$(BINARY_NAME)-profile -cpuprofile=cpu.prof run &
	@sleep 10
	@pkill -f $(BINARY_NAME)-profile
	@echo "CPU profile saved to cpu.prof"

.PHONY: mem-profile
mem-profile: profile
	@echo "Running memory profile..."
	@./$(BINARY_NAME)-profile -memprofile=mem.prof run &
	@sleep 10
	@pkill -f $(BINARY_NAME)-profile
	@echo "Memory profile saved to mem.prof"