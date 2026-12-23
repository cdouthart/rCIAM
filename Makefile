# rCIAM Makefile
# Common development, testing, packaging, container, and multi-platform build tasks.

.DEFAULT_GOAL := help

# --- Project metadata & tools ------------------------------------------------
APP_NAME      ?= rciam
BINS          ?= rciam-server rciam-bff rciam-mcp
BIN_FLAGS     := $(foreach b,$(BINS),--bin $(b))
CARGO         ?= cargo
RUSTUP        ?= rustup
DOCKER        ?= docker
MSRV          ?= 1.88.0

VERSION       ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0")
DIST_DIR      ?= dist
OPENAPI_FILE  ?= openapi.json
CARGO_FLAGS   ?= --locked
STRIP         ?= strip

# Docker image names & platforms
IMAGE_TAG          ?= local
SERVER_IMAGE       ?= rciam-server:$(IMAGE_TAG)
BFF_IMAGE          ?= rciam-bff:$(IMAGE_TAG)
MCP_IMAGE          ?= rciam-mcp:$(IMAGE_TAG)
UI_IMAGE           ?= rciam-ui:$(IMAGE_TAG)
DOCKER_PLATFORMS   ?= linux/amd64,linux/arm64

# Live integration test defaults (override as needed)
DATABASE_URL            ?= postgres://postgres:postgres@127.0.0.1:5432/rciam
VALKEY_URL              ?= redis://127.0.0.1:6379
RCIAM_TEST_DATABASE_URL ?= $(DATABASE_URL)
RCIAM_TEST_VALKEY_URL   ?= $(VALKEY_URL)

# Cross-compilation targets (override CROSS_TARGETS to customize)
TARGET_LINUX_AMD64   := x86_64-unknown-linux-gnu
TARGET_LINUX_ARM64   := aarch64-unknown-linux-gnu
TARGET_MACOS_AMD64   := x86_64-apple-darwin
TARGET_MACOS_ARM64   := aarch64-apple-darwin
TARGET_WINDOWS_AMD64 := x86_64-pc-windows-msvc

CROSS_TARGETS ?= \
	$(TARGET_LINUX_AMD64) \
	$(TARGET_LINUX_ARM64) \
	$(TARGET_MACOS_AMD64) \
	$(TARGET_MACOS_ARM64) \
	$(TARGET_WINDOWS_AMD64)

# Cross-compilation driver: auto | cross | zigbuild | cargo
#   auto     -> uses `cross` if installed, else `cargo zigbuild`, else `cargo`
#   cross    -> https://github.com/cross-rs/cross
#   zigbuild -> https://github.com/rust-cross/cargo-zigbuild
#   cargo    -> native `cargo build --target ...`
CROSS_TOOL ?= auto

ifeq ($(CROSS_TOOL),auto)
  ifneq ($(shell command -v cross 2>/dev/null),)
    CROSS_CMD := cross
  else ifneq ($(shell command -v cargo-zigbuild 2>/dev/null),)
    CROSS_CMD := $(CARGO) zigbuild
  else
    CROSS_CMD := $(CARGO)
  endif
else ifeq ($(CROSS_TOOL),cross)
  CROSS_CMD := cross
else ifeq ($(CROSS_TOOL),zigbuild)
  CROSS_CMD := $(CARGO) zigbuild
else ifeq ($(CROSS_TOOL),cargo)
  CROSS_CMD := $(CARGO)
else
  $(error Invalid CROSS_TOOL='$(CROSS_TOOL)'. Expected: auto, cross, zigbuild, or cargo)
endif

# Windows targets produce .exe binaries
define bin_ext
$(if $(findstring windows,$(1)),.exe,)
endef

# --- Phony declarations ------------------------------------------------------
.PHONY: help \
	build build-release release run-server run-bff run-mcp \
	check fmt fmt-check clippy msrv deny audit ci openapi \
	test test-doc test-integration test-functional test-conformance \
	install-targets build-target build-all \
	build-linux-amd64 build-linux-arm64 build-macos-amd64 build-macos-arm64 build-windows-amd64 \
	dist dist-target checksums \
	docker-build docker-build-server docker-build-bff docker-build-mcp docker-build-ui docker-build-multiarch \
	compose-up compose-down compose-down-v compose-logs \
	clean

# --- Help --------------------------------------------------------------------
help: ## Show this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m [VAR=value]\n\nTargets:\n"} \
		/^[a-zA-Z0-9_.-]+:.*?##/ { printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@printf "\nVariables:\n"
	@printf "  %-24s %s\n" "CROSS_TOOL" "$(CROSS_TOOL) (resolved: $(CROSS_CMD))"
	@printf "  %-24s %s\n" "CROSS_TARGETS" "$(CROSS_TARGETS)"
	@printf "  %-24s %s\n" "TARGET" "(for build-target / dist-target)"
	@printf "  %-24s %s\n" "VERSION" "$(VERSION)"
	@printf "  %-24s %s\n" "DIST_DIR" "$(DIST_DIR)"
	@printf "\n"

##@ Development & Run

build: ## Build debug binaries (rciam-server, rciam-bff, rciam-mcp)
	$(CARGO) build $(CARGO_FLAGS) $(BIN_FLAGS)

build-release: ## Build release binaries for the host platform
	$(CARGO) build --release $(CARGO_FLAGS) $(BIN_FLAGS)

release: build-release ## Alias for build-release

run-server: ## Run rciam-server locally
	$(CARGO) run $(CARGO_FLAGS) --bin rciam-server

run-bff: ## Run rciam-bff locally
	$(CARGO) run $(CARGO_FLAGS) --bin rciam-bff

run-mcp: ## Run rciam-mcp locally
	$(CARGO) run $(CARGO_FLAGS) --bin rciam-mcp

openapi: ## Generate OpenAPI 3.1 JSON spec (openapi.json)
	$(CARGO) run $(CARGO_FLAGS) --bin rciam-server -- --print-openapi > $(OPENAPI_FILE)
	@echo "Wrote $(OPENAPI_FILE)"

##@ Quality & Security

check: ## Type-check workspace and all targets
	$(CARGO) check --workspace --all-targets $(CARGO_FLAGS)

fmt: ## Format all Rust code with rustfmt
	$(CARGO) fmt --all

fmt-check: ## Verify Rust formatting without modifying files
	$(CARGO) fmt --all -- --check

clippy: ## Run Clippy across the workspace (warnings as errors)
	$(CARGO) clippy --workspace --all-targets $(CARGO_FLAGS) -- -D warnings

msrv: ## Check workspace compatibility with MSRV (default 1.88.0)
	$(CARGO) +$(MSRV) check --workspace --all-targets $(CARGO_FLAGS)

deny: ## Run cargo-deny (advisories, licenses, bans, sources)
	$(CARGO) deny check

audit: ## Run cargo-audit for security advisories
	$(CARGO) audit

ci: fmt-check clippy test test-doc ## Run local CI checks (fmt-check, clippy, test, test-doc)

##@ Testing

test: ## Run workspace unit and integration tests (uses nextest if available)
	@if command -v cargo-nextest >/dev/null 2>&1; then \
		$(CARGO) nextest run --workspace $(CARGO_FLAGS) --no-fail-fast; \
	else \
		$(CARGO) test --workspace $(CARGO_FLAGS); \
	fi

test-doc: ## Run Rust documentation tests
	$(CARGO) test --doc --workspace $(CARGO_FLAGS)

test-integration: ## Run live-service ignored tests (requires Postgres & Valkey)
	@DATABASE_URL="$(DATABASE_URL)" \
	VALKEY_URL="$(VALKEY_URL)" \
	RCIAM_TEST_DATABASE_URL="$(RCIAM_TEST_DATABASE_URL)" \
	RCIAM_TEST_VALKEY_URL="$(RCIAM_TEST_VALKEY_URL)" \
	sh -c 'if command -v cargo-nextest >/dev/null 2>&1; then \
		$(CARGO) nextest run --workspace $(CARGO_FLAGS) --run-ignored only --no-fail-fast; \
	else \
		$(CARGO) test --workspace $(CARGO_FLAGS) -- --ignored; \
	fi'

test-functional: ## Run Docker-based functional E2E test suite
	tests/functional/run.sh

test-conformance: ## Run OpenID Foundation conformance test suite
	tests/conformance/run.sh

##@ Multi-Platform Builds

install-targets: ## Install all rustup targets listed in CROSS_TARGETS
	$(RUSTUP) target add $(CROSS_TARGETS)

build-target: ## Build release binaries for TARGET=<triple>
	@test -n "$(TARGET)" || (echo "Error: TARGET is required (e.g. make build-target TARGET=aarch64-unknown-linux-gnu)" >&2; exit 1)
	@if echo "$(TARGET)" | grep -q "apple-darwin" && [ "$$(uname -s)" != "Darwin" ] && [ "$(CROSS_CMD)" = "$(CARGO)" ]; then \
		cc_var="CC_$$(echo "$(TARGET)" | tr '-' '_')"; \
		cc_dash="CC_$(TARGET)"; \
		if [ -z "$$(printenv "$$cc_var" 2>/dev/null)" ] && [ -z "$$(printenv "$$cc_dash" 2>/dev/null)" ]; then \
			echo "Error: Cross-compiling for $(TARGET) from Linux requires a macOS cross-compiler and SDK." >&2; \
			echo "  Install 'cargo-zigbuild' + 'zig' (or 'osxcross'), or build on a macOS host / GitHub Actions macOS runner." >&2; \
			echo "  (Crates like 'ring' and 'rquickjs' compile C code and cannot use the host Linux 'cc'.)" >&2; \
			exit 1; \
		fi; \
	fi
	@echo "==> Building $(BINS) for $(TARGET) using '$(CROSS_CMD)'"
	$(CROSS_CMD) build --release $(CARGO_FLAGS) --target "$(TARGET)" $(BIN_FLAGS)

build-linux-amd64: ## Build release binaries for Linux x86_64 (gnu)
	$(MAKE) build-target TARGET=$(TARGET_LINUX_AMD64)

build-linux-arm64: ## Build release binaries for Linux arm64 (gnu)
	$(MAKE) build-target TARGET=$(TARGET_LINUX_ARM64)

build-macos-amd64: ## Build release binaries for macOS x86_64
	$(MAKE) build-target TARGET=$(TARGET_MACOS_AMD64)

build-macos-arm64: ## Build release binaries for macOS arm64 (Apple Silicon)
	$(MAKE) build-target TARGET=$(TARGET_MACOS_ARM64)

build-windows-amd64: ## Build release binaries for Windows x86_64 (msvc)
	$(MAKE) build-target TARGET=$(TARGET_WINDOWS_AMD64)

build-all: ## Build release binaries for all platforms in CROSS_TARGETS
	@for target in $(CROSS_TARGETS); do \
		$(MAKE) build-target TARGET="$$target" || exit 1; \
	done

##@ Packaging & Release Archives

dist-target: build-target ## Package release archive for TARGET=<triple> into dist/
	@set -eu; \
	pkg_name="$(APP_NAME)-$(VERSION)-$(TARGET)"; \
	stage_dir="$(DIST_DIR)/$${pkg_name}"; \
	ext="$(call bin_ext,$(TARGET))"; \
	rm -rf "$${stage_dir}"; \
	mkdir -p "$${stage_dir}/config"; \
	for bin in $(BINS); do \
		src="target/$(TARGET)/release/$${bin}$${ext}"; \
		cp "$${src}" "$${stage_dir}/"; \
		if [ -z "$${ext}" ] && command -v "$(STRIP)" >/dev/null 2>&1; then \
			"$(STRIP)" "$${stage_dir}/$${bin}" 2>/dev/null || true; \
		fi; \
	done; \
	cp LICENSE README.md "$${stage_dir}/"; \
	cp config/default.toml config/bootstrap.example.yaml "$${stage_dir}/config/"; \
	cp -r migrations "$${stage_dir}/migrations"; \
	if [ -n "$${ext}" ]; then \
		(cd "$(DIST_DIR)" && zip -qr "$${pkg_name}.zip" "$${pkg_name}"); \
		echo "==> Created $(DIST_DIR)/$${pkg_name}.zip"; \
	else \
		tar -C "$(DIST_DIR)" -czf "$(DIST_DIR)/$${pkg_name}.tar.gz" "$${pkg_name}"; \
		echo "==> Created $(DIST_DIR)/$${pkg_name}.tar.gz"; \
	fi; \
	rm -rf "$${stage_dir}"

dist: ## Build and package archives for all CROSS_TARGETS + SHA256SUMS
	@rm -rf "$(DIST_DIR)"
	@mkdir -p "$(DIST_DIR)"
	@for target in $(CROSS_TARGETS); do \
		$(MAKE) dist-target TARGET="$$target" || exit 1; \
	done
	@$(MAKE) checksums

checksums: ## Generate SHA256SUMS for archives in dist/
	@set -eu; \
	cd "$(DIST_DIR)"; \
	files="$$(ls -1 $(APP_NAME)-*.tar.gz $(APP_NAME)-*.zip 2>/dev/null || true)"; \
	test -n "$${files}" || (echo "No archives found in $(DIST_DIR)/" >&2; exit 1); \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum $${files} > SHA256SUMS; \
	else \
		shasum -a 256 $${files} > SHA256SUMS; \
	fi; \
	cat SHA256SUMS

##@ Containers & Docker Compose

docker-build-server: ## Build rciam-server container image
	$(DOCKER) build -f Dockerfile -t $(SERVER_IMAGE) .

docker-build-bff: ## Build rciam-bff container image
	$(DOCKER) build -f docker/bff.Dockerfile -t $(BFF_IMAGE) .

docker-build-mcp: ## Build rciam-mcp container image
	$(DOCKER) build -f docker/mcp.Dockerfile -t $(MCP_IMAGE) .

docker-build-ui: ## Build rciam-ui container image
	$(DOCKER) build -f docker/ui.Dockerfile -t $(UI_IMAGE) .

docker-build: docker-build-server docker-build-bff docker-build-mcp docker-build-ui ## Build all local container images

docker-build-multiarch: ## Export multi-arch OCI archives to DIST_DIR (requires an OCI-capable buildx builder)
	@mkdir -p "$(DIST_DIR)"
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile -t $(SERVER_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-server.oci.tar" .
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f docker/bff.Dockerfile -t $(BFF_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-bff.oci.tar" .
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f docker/mcp.Dockerfile -t $(MCP_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-mcp.oci.tar" .
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f docker/ui.Dockerfile -t $(UI_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-ui.oci.tar" .

compose-up: ## Start the full local stack with Docker Compose
	$(DOCKER) compose up --build

compose-down: ## Stop the local Docker Compose stack
	$(DOCKER) compose down

compose-down-v: ## Stop the local Docker Compose stack and remove volumes
	$(DOCKER) compose down -v

compose-logs: ## Tail logs from the local Docker Compose stack
	$(DOCKER) compose logs -f

##@ Cleanup

clean: ## Remove Cargo target artifacts, dist/, and openapi.json
	$(CARGO) clean
	rm -rf $(DIST_DIR) $(OPENAPI_FILE)
