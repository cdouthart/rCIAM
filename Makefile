# rCIAM Makefile
# Common development, testing, packaging, container, and Linux multi-arch build tasks.

.DEFAULT_GOAL := help

# --- Project metadata & tools ------------------------------------------------
APP_NAME      ?= rciam
BINS          ?= rciam-server rciam-bff rciam-mcp rciam
BIN_FLAGS     := $(foreach b,$(BINS),--bin $(b))
CARGO         ?= cargo
RUSTUP        ?= rustup
# Container CLI (docker or podman)
DOCKER               ?= docker
CLUSTER_COMPOSE_FILE ?= docker-compose.cluster.yml
MSRV                 ?= 1.88.0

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
DOCKER_PLATFORMS   ?= linux/amd64,linux/arm64

# Live integration test defaults (override as needed)
DATABASE_URL            ?= postgres://postgres:postgres@127.0.0.1:5432/rciam
VALKEY_URL              ?= redis://127.0.0.1:6379
RCIAM_TEST_DATABASE_URL ?= $(DATABASE_URL)
RCIAM_TEST_VALKEY_URL   ?= $(VALKEY_URL)

# Cross-compilation targets (Linux only; override CROSS_TARGETS to customize)
TARGET_LINUX_AMD64   := x86_64-unknown-linux-gnu
TARGET_LINUX_ARM64   := aarch64-unknown-linux-gnu

CROSS_TARGETS ?= \
	$(TARGET_LINUX_AMD64) \
	$(TARGET_LINUX_ARM64)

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

# --- Phony declarations ------------------------------------------------------
.PHONY: help \
	build build-release release run-server run-bff run-mcp \
	check fmt fmt-check clippy msrv deny audit ci openapi \
	test test-ui test-doc test-integration test-functional test-conformance \
	install-targets build-target build-all \
	build-linux-amd64 build-linux-arm64 \
	dist dist-target checksums \
	docker-build docker-build-server docker-build-bff docker-build-mcp docker-build-multiarch \
	compose-up compose-down compose-down-v compose-logs \
	cluster-up cluster-up-d cluster-down cluster-down-v cluster-logs cluster-ps \
	helm-lint helm-template k8s-local-up k8s-local-down \
	k8s-local-load k8s-local-load-server k8s-local-load-bff k8s-local-load-mcp \
	k8s-local-reload-server k8s-local-reload-bff k8s-local-reload-mcp \
	kind-load kind-load-server kind-load-bff kind-load-mcp \
	kind-up kind-down kind-reload-server kind-reload-bff kind-reload-mcp \
	clean

# --- Help --------------------------------------------------------------------
help: ## Show this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m [VAR=value]\n\nTargets:\n"} \
		/^[a-zA-Z0-9_.-]+:.*?##/ { printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@printf "\nVariables:\n"
	@printf "  %-24s %s\n" "DOCKER" "$(DOCKER) (override with DOCKER=podman or DOCKER=\"docker --context kiri\")"
	@printf "  %-24s %s\n" "K8S_PROVIDER" "$(K8S_PROVIDER) (none | kind | minikube | kiri | k3s | custom)"
	@printf "  %-24s %s\n" "K8S_CONTEXT" "$(or $(K8S_CONTEXT),(current kubeconfig context))"
	@printf "  %-24s %s\n" "CLUSTER_COMPOSE_FILE" "$(CLUSTER_COMPOSE_FILE)"
	@printf "  %-24s %s\n" "CROSS_TOOL" "$(CROSS_TOOL) (resolved: $(CROSS_CMD))"
	@printf "  %-24s %s\n" "CROSS_TARGETS" "$(CROSS_TARGETS)"
	@printf "  %-24s %s\n" "TARGET" "(for build-target / dist-target)"
	@printf "  %-24s %s\n" "VERSION" "$(VERSION)"
	@printf "  %-24s %s\n" "DIST_DIR" "$(DIST_DIR)"
	@printf "\n"

##@ Development & Run

build: ## Build debug binaries (rciam-server, rciam-bff, rciam-mcp, rciam)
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

test-ui: ## Run Admin UI JavaScript unit tests
	node --test tests/ui/*.test.mjs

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

##@ Linux Multi-Arch Builds

install-targets: ## Install all rustup targets listed in CROSS_TARGETS
	$(RUSTUP) target add $(CROSS_TARGETS)

build-target: ## Build release binaries for TARGET=<triple>
	@test -n "$(TARGET)" || (echo "Error: TARGET is required (e.g. make build-target TARGET=aarch64-unknown-linux-gnu)" >&2; exit 1)
	@echo "==> Building $(BINS) for $(TARGET) using '$(CROSS_CMD)'"
	$(CROSS_CMD) build --release $(CARGO_FLAGS) --target "$(TARGET)" $(BIN_FLAGS)

build-linux-amd64: ## Build release binaries for Linux x86_64 (gnu)
	$(MAKE) build-target TARGET=$(TARGET_LINUX_AMD64)

build-linux-arm64: ## Build release binaries for Linux arm64 (gnu)
	$(MAKE) build-target TARGET=$(TARGET_LINUX_ARM64)

build-all: ## Build release binaries for all Linux targets in CROSS_TARGETS
	@for target in $(CROSS_TARGETS); do \
		$(MAKE) build-target TARGET="$$target" || exit 1; \
	done

##@ Packaging & Release Archives

dist-target: build-target ## Package release archive for TARGET=<triple> into dist/
	@set -eu; \
	pkg_name="$(APP_NAME)-$(VERSION)-$(TARGET)"; \
	stage_dir="$(DIST_DIR)/$${pkg_name}"; \
	rm -rf "$${stage_dir}"; \
	mkdir -p "$${stage_dir}/config"; \
	for bin in $(BINS); do \
		src="target/$(TARGET)/release/$${bin}"; \
		cp "$${src}" "$${stage_dir}/"; \
		if command -v "$(STRIP)" >/dev/null 2>&1; then \
			"$(STRIP)" "$${stage_dir}/$${bin}" 2>/dev/null || true; \
		fi; \
	done; \
	cp LICENSE README.md "$${stage_dir}/"; \
	cp config/default.toml config/bootstrap.example.yaml "$${stage_dir}/config/"; \
	cp -r migrations "$${stage_dir}/migrations"; \
	tar -C "$(DIST_DIR)" -czf "$(DIST_DIR)/$${pkg_name}.tar.gz" "$${pkg_name}"; \
	echo "==> Created $(DIST_DIR)/$${pkg_name}.tar.gz"; \
	rm -rf "$${stage_dir}"

dist: ## Build and package Linux archives for all CROSS_TARGETS + SHA256SUMS
	@rm -rf "$(DIST_DIR)"
	@mkdir -p "$(DIST_DIR)"
	@for target in $(CROSS_TARGETS); do \
		$(MAKE) dist-target TARGET="$$target" || exit 1; \
	done
	@$(MAKE) checksums

checksums: ## Generate SHA256SUMS for archives in dist/
	@set -eu; \
	cd "$(DIST_DIR)"; \
	files="$$(ls -1 $(APP_NAME)-*.tar.gz 2>/dev/null || true)"; \
	test -n "$${files}" || (echo "No archives found in $(DIST_DIR)/" >&2; exit 1); \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum $${files} > SHA256SUMS; \
	else \
		shasum -a 256 $${files} > SHA256SUMS; \
	fi; \
	cat SHA256SUMS

##@ Containers & Compose (Docker / Podman)

docker-build-server: ## Build rciam-server container image
	$(DOCKER) build -f Dockerfile -t $(SERVER_IMAGE) .

docker-build-bff: ## Build rciam-bff container image
	$(DOCKER) build -f docker/bff.Dockerfile -t $(BFF_IMAGE) .

docker-build-mcp: ## Build rciam-mcp container image
	$(DOCKER) build -f docker/mcp.Dockerfile -t $(MCP_IMAGE) .

docker-build: docker-build-server docker-build-bff docker-build-mcp ## Build all local container images

docker-build-multiarch: ## Export multi-arch OCI archives to DIST_DIR (requires an OCI-capable buildx builder)
	@mkdir -p "$(DIST_DIR)"
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile -t $(SERVER_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-server.oci.tar" .
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f docker/bff.Dockerfile -t $(BFF_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-bff.oci.tar" .
	$(DOCKER) buildx build --platform $(DOCKER_PLATFORMS) -f docker/mcp.Dockerfile -t $(MCP_IMAGE) --output "type=oci,dest=$(DIST_DIR)/rciam-mcp.oci.tar" .

compose-up: ## Start the full local stack with Docker/Podman Compose
	@mkdir -p local/bootstrap.d
	$(DOCKER) compose up --build

compose-down: ## Stop the local Docker/Podman Compose stack
	$(DOCKER) compose down

compose-down-v: ## Stop the local Docker/Podman Compose stack and remove volumes
	$(DOCKER) compose down -v

compose-logs: ## Tail logs from the local Docker/Podman Compose stack
	$(DOCKER) compose logs -f

cluster-up: ## Start the local 2-node cluster with Docker/Podman Compose
	@mkdir -p local/bootstrap.d
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) up --build

cluster-up-d: ## Start the local 2-node cluster in detached mode
	@mkdir -p local/bootstrap.d
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) up --build -d

cluster-down: ## Stop the local 2-node cluster
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) down

cluster-down-v: ## Stop the local 2-node cluster and remove volumes
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) down -v

cluster-logs: ## Tail logs from the local 2-node cluster
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) logs -f

cluster-ps: ## Show status of local 2-node cluster services
	$(DOCKER) compose -f $(CLUSTER_COMPOSE_FILE) ps

##@ Kubernetes (Helm)

HELM              ?= helm
HELM_CHART        ?= deploy/helm/rciam
K8S_NS            ?= rciam
# Local image loader: none | kind | minikube | kiri | k3s | custom
# For custom, set IMAGE_LOAD_CMD (the image reference is passed as the final argument).
K8S_PROVIDER      ?= none
K8S_CONTEXT       ?=
KIND              ?= kind
KIND_CLUSTER      ?= kind
MINIKUBE          ?= minikube
MINIKUBE_PROFILE  ?= minikube
KIRI_CONTAINER    ?= kiri-k8s
K3S               ?= k3s
IMAGE_LOAD_CMD    ?=
KUBECTL           ?= kubectl
IMAGE_REPO_PREFIX ?= $(if $(filter podman,$(notdir $(firstword $(DOCKER)))),localhost/,)
HELM_CONTEXT_ARGS := $(if $(K8S_CONTEXT),--kube-context $(K8S_CONTEXT),)
KUBECTL_ARGS      := $(if $(K8S_CONTEXT),--context $(K8S_CONTEXT),)
HELM_IMAGE_ARGS   := \
	--set server.image.repository=$(IMAGE_REPO_PREFIX)rciam-server \
	--set bff.image.repository=$(IMAGE_REPO_PREFIX)rciam-bff \
	--set mcp.image.repository=$(IMAGE_REPO_PREFIX)rciam-mcp

helm-lint: ## Lint the rCIAM Helm chart across all deployment profiles
	$(HELM) lint $(HELM_CHART) -f $(HELM_CHART)/values-local.yaml
	$(HELM) lint $(HELM_CHART) -f $(HELM_CHART)/values-tenant-isolated.yaml
	$(HELM) lint $(HELM_CHART) -f $(HELM_CHART)/values-saas-multitenant.yaml

helm-template: ## Render Helm templates for local, tenant-isolated, and saas-multitenant profiles
	$(HELM) template rciam $(HELM_CHART) -f $(HELM_CHART)/values-local.yaml -n $(K8S_NS) > /dev/null
	$(HELM) template rciam-acme $(HELM_CHART) -f $(HELM_CHART)/values-tenant-isolated.yaml -n rciam-acme > /dev/null
	$(HELM) template rciam $(HELM_CHART) -f $(HELM_CHART)/values-saas-multitenant.yaml -n rciam-prod > /dev/null
	@echo "All Helm profiles rendered successfully."

k8s-local-up: ## Deploy rCIAM to local Kubernetes (set K8S_CONTEXT if needed)
	$(HELM) upgrade --install rciam $(HELM_CHART) -f $(HELM_CHART)/values-local.yaml --namespace $(K8S_NS) --create-namespace $(HELM_CONTEXT_ARGS) $(HELM_IMAGE_ARGS)

k8s-local-down: ## Remove local Kubernetes rCIAM Helm release
	$(HELM) uninstall rciam --namespace $(K8S_NS) $(HELM_CONTEXT_ARGS)

define k8s_load_image
	@set -eu; \
	img="$(IMAGE_REPO_PREFIX)$(1):$(IMAGE_TAG)"; \
	case "$(K8S_PROVIDER)" in \
		none) \
			echo "==> K8S_PROVIDER=none: skipping image load for $$img (using shared host daemon)" ;; \
		kind) \
			tmp="$$(mktemp -t $(1).XXXXXX.tar)"; \
			trap 'rm -f "$$tmp"' EXIT; \
			echo "==> Loading $$img into kind cluster '$(KIND_CLUSTER)'"; \
			$(DOCKER) save -o "$$tmp" "$$img"; \
			$(KIND) load image-archive "$$tmp" --name "$(KIND_CLUSTER)" ;; \
		minikube) \
			echo "==> Loading $$img into minikube profile '$(MINIKUBE_PROFILE)'"; \
			$(MINIKUBE) -p "$(MINIKUBE_PROFILE)" image load "$$img" ;; \
		kiri) \
			echo "==> Loading $$img into kiri k8s container '$(KIRI_CONTAINER)'"; \
			$(DOCKER) save "$$img" | $(DOCKER) exec -i "$(KIRI_CONTAINER)" ctr -n k8s.io images import - ;; \
		k3s) \
			echo "==> Loading $$img into k3s containerd"; \
			$(DOCKER) save "$$img" | $(K3S) ctr -n k8s.io images import - ;; \
		custom) \
			test -n "$(IMAGE_LOAD_CMD)" || { echo "Error: IMAGE_LOAD_CMD is required when K8S_PROVIDER=custom" >&2; exit 1; }; \
			echo "==> Loading $$img with custom IMAGE_LOAD_CMD"; \
			$(IMAGE_LOAD_CMD) "$$img" ;; \
		*) \
			echo "Error: invalid K8S_PROVIDER='$(K8S_PROVIDER)'. Expected: none, kind, minikube, kiri, k3s, or custom" >&2; \
			exit 1 ;; \
	esac
endef

k8s-local-load-server: ## Load rciam-server image using K8S_PROVIDER
	$(call k8s_load_image,rciam-server)

k8s-local-load-bff: ## Load rciam-bff image using K8S_PROVIDER
	$(call k8s_load_image,rciam-bff)

k8s-local-load-mcp: ## Load rciam-mcp image using K8S_PROVIDER
	$(call k8s_load_image,rciam-mcp)

k8s-local-load: k8s-local-load-server k8s-local-load-bff k8s-local-load-mcp ## Load all local images using K8S_PROVIDER

k8s-local-reload-server: docker-build-server k8s-local-load-server ## Rebuild, load, and restart rciam-server
	$(KUBECTL) $(KUBECTL_ARGS) -n $(K8S_NS) rollout restart deployment/rciam-server

k8s-local-reload-bff: docker-build-bff k8s-local-load-bff ## Rebuild, load, and restart rciam-bff
	$(KUBECTL) $(KUBECTL_ARGS) -n $(K8S_NS) rollout restart deployment/rciam-bff

k8s-local-reload-mcp: docker-build-mcp k8s-local-load-mcp ## Rebuild, load, and restart rciam-mcp
	$(KUBECTL) $(KUBECTL_ARGS) -n $(K8S_NS) rollout restart deployment/rciam-mcp

# Backwards-compatible kind shortcuts
kind-load-server: ## Load rciam-server image into kind (alias for K8S_PROVIDER=kind)
	$(MAKE) k8s-local-load-server K8S_PROVIDER=kind

kind-load-bff: ## Load rciam-bff image into kind (alias for K8S_PROVIDER=kind)
	$(MAKE) k8s-local-load-bff K8S_PROVIDER=kind

kind-load-mcp: ## Load rciam-mcp image into kind (alias for K8S_PROVIDER=kind)
	$(MAKE) k8s-local-load-mcp K8S_PROVIDER=kind

kind-load: ## Load all local images into kind (alias for K8S_PROVIDER=kind)
	$(MAKE) k8s-local-load K8S_PROVIDER=kind

kind-up: docker-build kind-load k8s-local-up ## Build, load into kind, and deploy rCIAM via Helm

kind-down: k8s-local-down ## Remove rCIAM Helm release from kind

kind-reload-server: ## Rebuild, load, and restart rciam-server in kind
	$(MAKE) k8s-local-reload-server K8S_PROVIDER=kind

kind-reload-bff: ## Rebuild, load, and restart rciam-bff in kind
	$(MAKE) k8s-local-reload-bff K8S_PROVIDER=kind

kind-reload-mcp: ## Rebuild, load, and restart rciam-mcp in kind
	$(MAKE) k8s-local-reload-mcp K8S_PROVIDER=kind

##@ Cleanup

clean: ## Remove Cargo target artifacts, dist/, and openapi.json
	$(CARGO) clean
	rm -rf $(DIST_DIR) $(OPENAPI_FILE)
